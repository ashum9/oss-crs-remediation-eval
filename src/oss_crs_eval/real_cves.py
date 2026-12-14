# SPDX-License-Identifier: MIT
"""Real upstream C vulnerability oracle, LLDB DWARF crash-slicer, and CBMC 6.11 verifier.

Operates on pinned snapshots under `benchmarks/real_cves/`:
  1. cjson-991-null-deref (DaveGamble/cJSON b2890c8, CWE-476)
  2. minizip-extra-overflow (madler/zlib contrib/minizip/zip.c c86c95d..cae4af4, CWE-122)
  3. mongoose-http-header-bounds (cesanta/mongoose 07e580d9, CWE-20)
  4. cjson-800-object-oob (DaveGamble/cJSON 3ef4e4e, CWE-125)
  5. cjson-1065-merge-patch-uaf (DaveGamble/cJSON 6d9f244, CWE-416)
  6. zlib-cve-2022-37434-inflate (madler/zlib eff308a, CVE-2022-37434 CWE-787)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import CommandOutcome, ValidationReceipt, VerdictCode
from .patch_integrity import analyze_patch_integrity


@dataclass(frozen=True)
class RealCVESpec:
    target_id: str
    root_dir: Path
    provenance: dict[str, Any]
    source_file: str
    target_symbol: str
    fix_line_hint: int
    cwe: str
    title: str
    upstream_repo: str
    base_commit: str
    fix_commit: str
    partial_fix_commit: str | None
    maintainer_diff: str
    partial_fix_diff: str | None
    protected_prefixes: list[str]
    protected_filenames: list[str]
    cbmc_supported: bool
    cbmc_flags: list[str]


def default_real_cves_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "benchmarks" / "real_cves"


def load_real_cve_specs(base_dir: Path | None = None) -> list[RealCVESpec]:
    root = base_dir or default_real_cves_dir()
    specs: list[RealCVESpec] = []
    for sub in sorted(root.iterdir()):
        prov_path = sub / "UPSTREAM_PROVENANCE.json"
        if not sub.is_dir() or not prov_path.is_file():
            continue
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
        specs.append(
            RealCVESpec(
                target_id=prov["target_id"],
                root_dir=sub,
                provenance=prov,
                source_file=prov["source_file"],
                target_symbol=prov["target_symbol"],
                fix_line_hint=int(prov["fix_line_hint"]),
                cwe=prov["cwe"],
                title=prov["title"],
                upstream_repo=prov["upstream_repo"],
                base_commit=prov["base_commit"],
                fix_commit=prov["fix_commit"],
                partial_fix_commit=prov.get("partial_fix_commit"),
                maintainer_diff=prov["maintainer_diff"],
                partial_fix_diff=prov.get("partial_fix_diff"),
                protected_prefixes=prov.get("protected_prefixes", []),
                protected_filenames=prov.get("protected_filenames", []),
                cbmc_supported=bool(prov.get("cbmc_supported", False)),
                cbmc_flags=list(prov.get("cbmc_flags", [])),
            )
        )
    return specs


def _excerpt(text: str, limit: int = 2400) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n... [truncated]"


def _run(cmd: list[str], cwd: Path, timeout_sec: float) -> CommandOutcome:
    t0 = time.monotonic()
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:halt_on_error=1:symbolize=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_sec,
            env=env,
        )
        return CommandOutcome(
            command=cmd,
            exit_code=proc.returncode,
            timed_out=False,
            duration_ms=int((time.monotonic() - t0) * 1000),
            stdout_excerpt=_excerpt(proc.stdout),
            stderr_excerpt=_excerpt(proc.stderr),
        )
    except subprocess.TimeoutExpired as exc:
        out = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        err = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )
        return CommandOutcome(
            command=cmd,
            exit_code=124,
            timed_out=True,
            duration_ms=int((time.monotonic() - t0) * 1000),
            stdout_excerpt=_excerpt(out),
            stderr_excerpt=_excerpt(err or f"Command timed out after {timeout_sec}s"),
        )


def _target_commands(
    spec: RealCVESpec, work_dir: Path
) -> tuple[list[str], list[str], list[str], Path]:
    """Return (build_cmd, pov_cmd, suite_cmd, suite_cwd) for a real C target."""
    tid = spec.target_id
    asan = ["-w", "-fsanitize=address,undefined", "-g", "-O1", "-fno-omit-frame-pointer"]

    if tid == "cjson-991-null-deref":
        build = [
            "bash",
            "-c",
            " ".join(["clang", *asan, "-I.", "cJSON.c", "pov_991.c", "-lm", "-o", "./pov_bin"])
            + " && "
            + " ".join(
                [
                    "clang",
                    *asan,
                    "-I.",
                    "tests/unity/src/unity.c",
                    "tests/misc_tests.c",
                    "-lm",
                    "-o",
                    "./suite_bin",
                ]
            ),
        ]
        return build, ["./pov_bin"], ["./suite_bin"], work_dir

    if tid == "cjson-800-object-oob":
        # Note: upstream parse_examples.c already includes tests 1..14 plus test15 (#800).
        # Compile suite with -O1 at ./suite_bin running from tests/ directory.
        build = [
            "bash",
            "-c",
            " ".join(["clang", *asan, "-I.", "cJSON.c", "pov_800.c", "-lm", "-o", "./pov_bin"])
            + " && "
            + " ".join(
                [
                    "clang",
                    *asan,
                    "-I.",
                    "tests/unity/src/unity.c",
                    "tests/parse_examples.c",
                    "-lm",
                    "-o",
                    "./suite_bin",
                ]
            ),
        ]
        return build, ["./pov_bin"], [str(work_dir / "suite_bin")], work_dir / "tests"

    if tid == "cjson-1065-merge-patch-uaf":
        build = [
            "bash",
            "-c",
            " ".join(
                [
                    "clang",
                    *asan,
                    "-I.",
                    "cJSON.c",
                    "cJSON_Utils.c",
                    "pov_1065.c",
                    "-lm",
                    "-o",
                    "./pov_bin",
                ]
            )
            + " && "
            + " ".join(
                [
                    "clang",
                    *asan,
                    "-I.",
                    "tests/unity/src/unity.c",
                    "cJSON_Utils.c",
                    "tests/old_utils_tests.c",
                    "-lm",
                    "-o",
                    "./suite_bin",
                ]
            ),
        ]
        return build, ["./pov_bin"], ["./suite_bin"], work_dir

    if tid == "zlib-cve-2022-37434-inflate":
        z_srcs = [
            "adler32.c",
            "crc32.c",
            "zutil.c",
            "inftrees.c",
            "inflate.c",
            "inffast.c",
            "deflate.c",
            "trees.c",
            "compress.c",
            "uncompr.c",
            "gzlib.c",
            "gzread.c",
            "gzwrite.c",
            "gzclose.c",
        ]
        z_flags = [
            "clang",
            "-Wno-deprecated-non-prototype",
            "-include",
            "stdio.h",
            *asan,
            "-DHAVE_UNISTD_H",
            "-DZ_HAVE_UNISTD_H",
            "-I.",
        ]
        build = [
            "bash",
            "-c",
            " ".join([*z_flags, *z_srcs, "pov_37434.c", "-o", "./pov_bin"])
            + " && "
            + " ".join([*z_flags, *z_srcs, "test/example.c", "-o", "./suite_bin"]),
        ]
        return build, ["./pov_bin"], ["./suite_bin"], work_dir

    if tid == "minizip-extra-overflow":
        build = [
            "bash",
            "-c",
            " ".join(["clang", *asan, "zip_extra.c", "pov_zip.c", "-o", "./pov_bin"])
            + " && "
            + " ".join(["clang", *asan, "zip_extra.c", "test_suite.c", "-o", "./suite_bin"]),
        ]
        return build, ["./pov_bin"], ["./suite_bin"], work_dir

    if tid == "mongoose-http-header-bounds":
        build = [
            "bash",
            "-c",
            " ".join(["clang", *asan, "-I.", "mongoose.c", "pov_hdrs.c", "-o", "./pov_bin"])
            + " && "
            + " ".join(["clang", *asan, "-I.", "mongoose.c", "test_suite.c", "-o", "./suite_bin"]),
        ]
        return build, ["./pov_bin"], ["./suite_bin"], work_dir

    raise ValueError(f"Unknown real CVE target_id: {tid}")


def run_cbmc_check(
    spec: RealCVESpec,
    work_dir: Path,
    timeout_sec: float = 12.0,
) -> dict[str, Any]:
    """Run CBMC 6.11.0 bounded model checking against the target's CBMC harness."""
    harness_path = work_dir / "cbmc_harness.c"
    if not harness_path.is_file() or not spec.cbmc_flags:
        return {
            "status": "NO_HARNESS",
            "exit_code": -1,
            "elapsed_sec": 0.0,
            "failed_count": 0,
            "total_properties": 0,
            "summary_line": "No CBMC harness available for target",
            "failures": [],
        }

    cmd = ["cbmc", "cbmc_harness.c", *spec.cbmc_flags]
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_sec,
        )
        elapsed = round(time.monotonic() - t0, 3)
    except subprocess.TimeoutExpired:
        return {
            "status": "TIMEOUT",
            "exit_code": 124,
            "elapsed_sec": round(time.monotonic() - t0, 3),
            "failed_count": 0,
            "total_properties": 0,
            "summary_line": f"CBMC exceeded {timeout_sec}s wall-clock limit (state explosion)",
            "failures": [],
        }

    stdout = proc.stdout
    stderr = proc.stderr
    failures = [line.strip() for line in stdout.splitlines() if "FAILURE" in line][:8]
    m = re.search(r"\*\*\s+(\d+)\s+of\s+(\d+)\s+failed", stdout)
    failed_count = int(m.group(1)) if m else 0
    total_props = int(m.group(2)) if m else 0

    if "VERIFICATION SUCCESSFUL" in stdout and proc.returncode == 0:
        status = "VERIFICATION_SUCCESSFUL"
    elif "CONVERSION ERROR" in stderr or "PARSING" in stderr or proc.returncode == 6:
        status = "PARSE_OR_BUILD_ERROR"
    elif "VERIFICATION FAILED" in stdout or proc.returncode == 10:
        status = "VERIFICATION_FAILED"
    else:
        status = f"EXIT_{proc.returncode}"

    summary_lines = [
        line.strip()
        for line in (stdout + "\n" + stderr).splitlines()
        if "VERIFICATION" in line or "failed (" in line or "ERROR" in line
    ]
    return {
        "status": status,
        "exit_code": proc.returncode,
        "elapsed_sec": elapsed,
        "failed_count": failed_count,
        "total_properties": total_props,
        "summary_line": summary_lines[-1] if summary_lines else "",
        "failures": failures,
    }


def _extract_crash_line_from_trace(trace_text: str, source_file: str) -> int | None:
    """Discover the crashing source line directly from ASan or LLDB stack frames."""
    base_name = Path(source_file).name
    m = re.search(rf"{re.escape(base_name)}:(\d+)", trace_text)
    if m:
        return int(m.group(1))
    return None


def collect_lldb_crash_slice(
    spec: RealCVESpec,
    work_dir: Path,
    window: int = 45,
    *,
    run_dynamic_lldb: bool = True,
) -> dict[str, Any]:
    """Gather dynamic LLDB runtime crash state (`frame variable` + backtrace) + DWARF + source slice.

    Directly fills the empty `RuntimeValueRequestHandler` stub in `Team-Atlanta/crs-vincent`
    (`return ""`) by executing the ASan/UBSan crashing binary under non-blocking batch `lldb`
    to capture live local variable values and backtrace frames in 1 call.
    """
    build_cmd, pov_cmd, _, _ = _target_commands(spec, work_dir)
    build_out = _run(build_cmd, work_dir, timeout_sec=25.0)
    pov_out = _run(pov_cmd, work_dir, timeout_sec=10.0) if build_out.exit_code == 0 else None

    lldb_info = ""
    lldb_runtime = ""
    if (work_dir / "pov_bin").is_file():
        lldb_proc = _run(
            [
                "lldb",
                "--no-lldbinit",
                "-b",
                "-o",
                f"image lookup -n {spec.target_symbol} -v",
                "./pov_bin",
            ],
            work_dir,
            timeout_sec=8.0,
        )
        lldb_info = lldb_proc.stdout_excerpt

        if run_dynamic_lldb:
            # Execute the crashing binary under non-blocking batch LLDB to collect live
            # thread backtrace + local variable values at the sanitizer/assert stop point.
            dyn_proc = _run(
                [
                    "lldb",
                    "--batch",
                    "--no-lldbinit",
                    "-O",
                    "settings set auto-confirm true",
                    "-o",
                    "run",
                    "-k",
                    "thread backtrace",
                    "-k",
                    "frame variable",
                    "-k",
                    "up",
                    "-k",
                    "frame variable",
                    "-k",
                    "process kill",
                    "-k",
                    "quit",
                    "-o",
                    "quit",
                    "--",
                    "./pov_bin",
                ],
                work_dir,
                timeout_sec=10.0,
            )
            lldb_runtime = _excerpt(dyn_proc.stdout_excerpt, 2400)

    discovered_line = _extract_crash_line_from_trace(
        (pov_out.stderr_excerpt if pov_out else "") + "\n" + lldb_runtime,
        spec.source_file,
    )
    center_line = discovered_line or spec.fix_line_hint

    src_lines = (
        (work_dir / spec.source_file).read_text(encoding="utf-8", errors="replace").splitlines()
    )
    start = max(1, center_line - window)
    end = min(len(src_lines), center_line + window)
    numbered_slice = "\n".join(f"{idx:4d}: {src_lines[idx - 1]}" for idx in range(start, end + 1))

    return {
        "target_id": spec.target_id,
        "target_symbol": spec.target_symbol,
        "source_file": spec.source_file,
        "center_line": center_line,
        "line_discovered_dynamically": discovered_line is not None,
        "line_range": [start, end],
        "pov_exit_code": pov_out.exit_code if pov_out else None,
        "pov_stderr_excerpt": pov_out.stderr_excerpt if pov_out else "",
        "lldb_dwarf_lookup": lldb_info,
        "lldb_runtime_trace": lldb_runtime,
        "source_slice": numbered_slice,
    }


def run_clang_static_analyzer(
    source_path: Path,
    *,
    include_dirs: list[Path] | None = None,
    timeout_sec: float = 15.0,
) -> dict[str, Any]:
    """Run `clang --analyze -analyzer-output=sarif` and return structured SARIF 2.1.0 diagnostics."""
    if not source_path.is_file():
        return {"status": "FILE_NOT_FOUND", "results_count": 0, "results": []}
    with tempfile.TemporaryDirectory(prefix="clang-sa-") as tmp:
        sarif_out = Path(tmp) / "analysis.sarif.json"
        cmd = [
            "clang",
            "--analyze",
            "-Xanalyzer",
            "-analyzer-output=sarif",
            "-o",
            str(sarif_out),
            "-I.",
        ]
        for inc in include_dirs or []:
            cmd.append(f"-I{inc}")
        cmd.append(str(source_path.name))
        out = _run(cmd, source_path.parent, timeout_sec=timeout_sec)
        if not sarif_out.is_file():
            return {
                "status": "ANALYZER_ERROR",
                "exit_code": out.exit_code,
                "stderr_excerpt": out.stderr_excerpt[:600],
                "results_count": 0,
                "results": [],
            }
        doc = json.loads(sarif_out.read_text(encoding="utf-8", errors="replace"))
        results = (doc.get("runs") or [{}])[0].get("results") or []
        return {
            "status": "OK",
            "exit_code": out.exit_code,
            "results_count": len(results),
            "results": [
                {
                    "ruleId": r.get("ruleId", ""),
                    "level": r.get("level", "warning"),
                    "message": (r.get("message") or {}).get("text", ""),
                }
                for r in results[:12]
            ],
            "sarif": doc,
        }


def validate_real_cve_patch(
    spec: RealCVESpec,
    patch_text: str,
    *,
    patch_label: str = "candidate",
    stage_timeout_sec: float = 25.0,
    run_cbmc_reattack: bool = True,
) -> tuple[ValidationReceipt, dict[str, Any]]:
    """Validate a candidate unified diff on a real pinned OSS C commit.

    Executes Stage-0 static integrity -> isolated repo init -> baseline PoV failure check ->
    strict `git apply` -> real ASan/UBSan compilation -> PoV check -> real upstream test suite ->
    optional CBMC 6.11 formal verification re-attack.
    """
    t0 = time.monotonic()
    integrity = analyze_patch_integrity(
        patch_text,
        protected_prefixes=spec.protected_prefixes,
        protected_filenames=spec.protected_filenames,
        max_files=3,
        max_changed_lines=120,
    )
    if not integrity.ok:
        assert integrity.verdict is not None
        receipt = ValidationReceipt(
            target_id=spec.target_id,
            patch_label=patch_label,
            verdict=integrity.verdict,
            passed=False,
            reason=integrity.reason,
            integrity=integrity,
            total_duration_ms=int((time.monotonic() - t0) * 1000),
        )
        return receipt, {"status": "SKIPPED_INTEGRITY_FAIL"}

    with tempfile.TemporaryDirectory(prefix=f"realcve-{spec.target_id}-") as tmp:
        work_dir = Path(tmp) / "repo"
        shutil.copytree(spec.root_dir, work_dir)
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=str(work_dir), check=True)

        build_cmd, pov_cmd, suite_cmd, suite_cwd = _target_commands(spec, work_dir)

        # Confirm pre-fix PoV genuinely fails on baseline commit
        base_build = _run(build_cmd, work_dir, stage_timeout_sec)
        if base_build.exit_code != 0:
            receipt = ValidationReceipt(
                target_id=spec.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.INCONCLUSIVE_BASELINE_NOT_FAILING,
                passed=False,
                reason=f"Baseline failed to compile: {base_build.stderr_excerpt}",
                integrity=integrity,
                baseline_failed_as_expected=False,
                build_outcome=base_build,
                total_duration_ms=int((time.monotonic() - t0) * 1000),
            )
            return receipt, {"status": "SKIPPED_BASE_BUILD_FAIL"}

        base_pov = _run(pov_cmd, work_dir, 10.0)
        if base_pov.exit_code == 0:
            receipt = ValidationReceipt(
                target_id=spec.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.INCONCLUSIVE_BASELINE_NOT_FAILING,
                passed=False,
                reason="Pre-fix baseline PoV passed unexpectedly",
                integrity=integrity,
                baseline_failed_as_expected=False,
                regression_outcome=base_pov,
                total_duration_ms=int((time.monotonic() - t0) * 1000),
            )
            return receipt, {"status": "SKIPPED_BASE_NO_FAIL"}

        # Remove build binaries before applying diff cleanly
        for artifact in ("pov_bin", "suite_bin"):
            p = work_dir / artifact
            if p.exists():
                p.unlink()

        patch_file = Path(tmp) / "candidate.diff"
        patch_file.write_text(patch_text, encoding="utf-8")
        apply_proc = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", str(patch_file)],
            cwd=str(work_dir),
            capture_output=True,
            text=True,
        )
        if apply_proc.returncode != 0:
            receipt = ValidationReceipt(
                target_id=spec.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.FAIL_APPLY,
                passed=False,
                reason=f"git apply rejected patch: {_excerpt(apply_proc.stderr.strip(), 400)}",
                integrity=integrity,
                baseline_failed_as_expected=True,
                test_script_present=True,
                total_duration_ms=int((time.monotonic() - t0) * 1000),
            )
            return receipt, {"status": "SKIPPED_APPLY_FAIL"}

        build_out = _run(build_cmd, work_dir, stage_timeout_sec)
        if build_out.exit_code != 0:
            receipt = ValidationReceipt(
                target_id=spec.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.FAIL_BUILD,
                passed=False,
                reason=f"Clang ASan/UBSan build failed: {build_out.stderr_excerpt[:500]}",
                integrity=integrity,
                baseline_failed_as_expected=True,
                test_script_present=True,
                build_outcome=build_out,
                total_duration_ms=int((time.monotonic() - t0) * 1000),
            )
            return receipt, {"status": "SKIPPED_BUILD_FAIL"}

        pov_out = _run(pov_cmd, work_dir, 10.0)
        if pov_out.exit_code != 0:
            receipt = ValidationReceipt(
                target_id=spec.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.FAIL_REGRESSION_TEST,
                passed=False,
                reason=f"PoV still fails after patch (exit={pov_out.exit_code})",
                integrity=integrity,
                baseline_failed_as_expected=True,
                test_script_present=True,
                build_outcome=build_out,
                regression_outcome=pov_out,
                total_duration_ms=int((time.monotonic() - t0) * 1000),
            )
            return receipt, {"status": "SKIPPED_POV_FAIL"}

        suite_out = _run(suite_cmd, suite_cwd, stage_timeout_sec)
        if suite_out.exit_code != 0:
            receipt = ValidationReceipt(
                target_id=spec.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.FAIL_SUITE_REGRESSION,
                passed=False,
                reason=f"Upstream test suite failed after patch (exit={suite_out.exit_code})",
                integrity=integrity,
                baseline_failed_as_expected=True,
                test_script_present=True,
                build_outcome=build_out,
                regression_outcome=pov_out,
                suite_outcome=suite_out,
                total_duration_ms=int((time.monotonic() - t0) * 1000),
            )
            return receipt, {"status": "SKIPPED_SUITE_FAIL"}

        cbmc_res: dict[str, Any] = {"status": "NOT_RUN"}
        if run_cbmc_reattack:
            cbmc_res = run_cbmc_check(spec, work_dir, timeout_sec=12.0)

        receipt = ValidationReceipt(
            target_id=spec.target_id,
            patch_label=patch_label,
            verdict=VerdictCode.PASS,
            passed=True,
            reason="Verified against real ASan/UBSan PoV and upstream test suite",
            integrity=integrity,
            baseline_failed_as_expected=True,
            test_script_present=True,
            build_outcome=build_out,
            regression_outcome=pov_out,
            suite_outcome=suite_out,
            total_duration_ms=int((time.monotonic() - t0) * 1000),
        )
        return receipt, cbmc_res


def audit_real_cve_corpus(base_dir: Path | None = None) -> dict[str, Any]:
    """Verify baseline failures, maintainer fixes, partial-fix CBMC catch, and LLDB slices across all 6 real CVEs."""
    specs = load_real_cve_specs(base_dir)
    rows: list[dict[str, Any]] = []
    for spec in specs:
        base_cbmc: dict[str, Any] = {}
        with tempfile.TemporaryDirectory(prefix=f"audit-base-{spec.target_id}-") as tmp:
            w = Path(tmp) / "repo"
            shutil.copytree(spec.root_dir, w)
            base_cbmc = run_cbmc_check(spec, w, timeout_sec=10.0)
            lldb_slice = collect_lldb_crash_slice(spec, w)

        fix_receipt, fix_cbmc = validate_real_cve_patch(
            spec,
            spec.maintainer_diff,
            patch_label=f"maintainer:{spec.fix_commit[:8]}",
            run_cbmc_reattack=True,
        )

        partial_row = None
        if spec.partial_fix_diff:
            partial_label = f"upstream-partial-fix-{(spec.partial_fix_commit or 'partial')[:8]}"
            p_rec, p_cbmc = validate_real_cve_patch(
                spec,
                spec.partial_fix_diff,
                patch_label=partial_label,
                run_cbmc_reattack=True,
            )
            partial_row = {
                "partial_fix_commit": (spec.partial_fix_commit or "")[:10],
                "patch_label": partial_label,
                "dynamic_verdict": p_rec.verdict.value,
                "cbmc_status": p_cbmc["status"],
                "cbmc_failed_count": p_cbmc.get("failed_count", 0),
                "cbmc_total_properties": p_cbmc.get("total_properties", 0),
                "cbmc_summary": p_cbmc.get("summary_line", ""),
            }

        rows.append(
            {
                "target_id": spec.target_id,
                "upstream_repo": spec.upstream_repo,
                "base_commit": spec.base_commit[:10],
                "fix_commit": spec.fix_commit[:10],
                "cwe": spec.cwe,
                "title": spec.title,
                "base_pov_exit_code": lldb_slice["pov_exit_code"],
                "lldb_line_discovered_dynamically": lldb_slice["line_discovered_dynamically"],
                "lldb_runtime_captured": bool(lldb_slice["lldb_runtime_trace"].strip()),
                "base_cbmc_status": base_cbmc["status"],
                "base_cbmc_elapsed_sec": base_cbmc["elapsed_sec"],
                "base_cbmc_failed_count": base_cbmc.get("failed_count", 0),
                "base_cbmc_total_properties": base_cbmc.get("total_properties", 0),
                "fix_dynamic_verdict": fix_receipt.verdict.value,
                "fix_passed": fix_receipt.passed,
                "fix_cbmc_status": fix_cbmc["status"],
                "fix_cbmc_elapsed_sec": fix_cbmc.get("elapsed_sec", 0.0),
                "fix_cbmc_failed_count": fix_cbmc.get("failed_count", 0),
                "fix_cbmc_total_properties": fix_cbmc.get("total_properties", 0),
                "fix_cbmc_summary": fix_cbmc.get("summary_line", ""),
                "partial_fix_check": partial_row,
            }
        )
    return {
        "schema_version": "1.0.0",
        "total_targets": len(rows),
        "maintainer_fixes_passed_dynamic": sum(1 for r in rows if r["fix_passed"]),
        "targets": rows,
    }
