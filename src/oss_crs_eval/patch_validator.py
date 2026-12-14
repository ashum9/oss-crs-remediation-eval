# SPDX-License-Identifier: MIT
"""7-stage isolated defensive patch-validation harness.

Takes a pinned pre-fix git repository, a maintainer regression test, a full
functional test suite, and a candidate unified diff patch, and executes:
  Stage 0: Static diff integrity & anti-cheat gate (no test/harness/sanitizer tampering)
  Stage 1: Ephemeral isolated checkout from pinned git commit
  Stage 2: Pre-patch baseline verification (regression test MUST fail; tests MUST exist)
  Stage 3: Strict `git apply` (no lenient `--fuzz=3` misapplication)
  Stage 4: Build / compile check (ASan+UBSan for C, py_compile for Python)
  Stage 5: Maintainer regression test verification (MUST pass after patch)
  Stage 6: Full functional test suite verification (MUST pass without regressions)
  Stage 7: Auditable typed ValidationReceipt
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .models import (
    BenchmarkTarget,
    CommandOutcome,
    ValidationReceipt,
    VerdictCode,
)
from .patch_integrity import analyze_patch_integrity

_EXCERPT_LIMIT = 2000


def _excerpt(text: str) -> str:
    if len(text) <= _EXCERPT_LIMIT:
        return text
    return text[:_EXCERPT_LIMIT] + "\n... [truncated]"


def _run_cmd(cmd: list[str], cwd: Path, timeout_sec: float) -> CommandOutcome:
    t0 = time.monotonic()
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:halt_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_sec,
            env=env,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return CommandOutcome(
            command=cmd,
            exit_code=proc.returncode,
            timed_out=False,
            duration_ms=elapsed_ms,
            stdout_excerpt=_excerpt(proc.stdout),
            stderr_excerpt=_excerpt(proc.stderr),
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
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
            duration_ms=elapsed_ms,
            stdout_excerpt=_excerpt(out),
            stderr_excerpt=_excerpt(err or f"Command timed out after {timeout_sec}s"),
        )


def materialize_target_repo(target: BenchmarkTarget, dest_dir: Path) -> Path:
    """Materialize a pinned, deterministic local git repository for a benchmark target."""
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    all_files = {**target.source_files, **target.test_files}
    if target.run_tests_script is not None:
        all_files["run_tests.sh"] = target.run_tests_script

    for rel_path, content in sorted(all_files.items()):
        full = dest_dir / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8")
        if rel_path.endswith(".sh"):
            full.chmod(0o755)

    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "OSS-CRS Benchmark",
        "GIT_AUTHOR_EMAIL": "benchmark@oss-crs.local",
        "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
        "GIT_COMMITTER_NAME": "OSS-CRS Benchmark",
        "GIT_COMMITTER_EMAIL": "benchmark@oss-crs.local",
        "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    }
    subprocess.run(
        ["git", "init", "-q", "-b", "main"],
        cwd=str(dest_dir),
        check=True,
        env=git_env,
    )
    subprocess.run(["git", "add", "."], cwd=str(dest_dir), check=True, env=git_env)
    subprocess.run(
        ["git", "commit", "-q", "-m", f"base: pre-fix snapshot for {target.target_id}"],
        cwd=str(dest_dir),
        check=True,
        env=git_env,
    )
    return dest_dir


def validate_patch(
    target: BenchmarkTarget,
    repo_path: Path,
    patch_text: str,
    *,
    patch_label: str = "candidate",
    stage_timeout_sec: float = 15.0,
    require_test_script: bool = True,
) -> ValidationReceipt:
    """Execute the full 7-stage defensive validation pipeline on one candidate patch."""
    t_start = time.monotonic()

    # Stage 0: Static diff integrity & anti-cheat gate
    integrity = analyze_patch_integrity(
        patch_text,
        protected_prefixes=target.protected_path_prefixes,
        protected_filenames=target.protected_filenames,
    )
    if not integrity.ok:
        assert integrity.verdict is not None
        return ValidationReceipt(
            target_id=target.target_id,
            patch_label=patch_label,
            verdict=integrity.verdict,
            passed=False,
            reason=integrity.reason,
            integrity=integrity,
            total_duration_ms=int((time.monotonic() - t_start) * 1000),
        )

    # Stage 1: Clean ephemeral checkout (never mutate caller's repo_path)
    with tempfile.TemporaryDirectory(prefix=f"oss-crs-val-{target.target_id}-") as tmp:
        work_repo = Path(tmp) / "repo"
        shutil.copytree(repo_path, work_repo)

        # Stage 2a: Explicit test-script presence check (prevents silent skipped-test false positives)
        has_test_script = (work_repo / "run_tests.sh").is_file() or (
            work_repo / "test.sh"
        ).is_file()
        if require_test_script and not has_test_script:
            return ValidationReceipt(
                target_id=target.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.INCONCLUSIVE_NO_TESTS,
                passed=False,
                reason=(
                    "No run_tests.sh or test.sh present in target; refusing to "
                    "classify skipped tests as PASS (OSS-CRS builder-sidecar test_skipped gap)"
                ),
                integrity=integrity,
                test_script_present=False,
                total_duration_ms=int((time.monotonic() - t_start) * 1000),
            )

        # Stage 2b: Pre-patch baseline falsification check — build & confirm regression test FAILS
        base_build = _run_cmd(target.build_command, work_repo, stage_timeout_sec)
        if base_build.exit_code != 0:
            return ValidationReceipt(
                target_id=target.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.INCONCLUSIVE_BASELINE_NOT_FAILING,
                passed=False,
                reason=f"Pre-fix baseline failed to build (exit={base_build.exit_code})",
                integrity=integrity,
                baseline_failed_as_expected=False,
                test_script_present=has_test_script,
                build_outcome=base_build,
                total_duration_ms=int((time.monotonic() - t_start) * 1000),
            )

        base_reg = _run_cmd(target.regression_test_command, work_repo, stage_timeout_sec)
        if base_reg.exit_code == 0:
            return ValidationReceipt(
                target_id=target.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.INCONCLUSIVE_BASELINE_NOT_FAILING,
                passed=False,
                reason=(
                    "Maintainer regression test already passed on unpatched base commit; "
                    "cannot confirm patch remedies the defect"
                ),
                integrity=integrity,
                baseline_failed_as_expected=False,
                test_script_present=has_test_script,
                regression_outcome=base_reg,
                total_duration_ms=int((time.monotonic() - t_start) * 1000),
            )

        # Stage 3: Strict `git apply` (no `--fuzz=3` silent misapplication)
        patch_file = Path(tmp) / "candidate.diff"
        patch_file.write_text(patch_text, encoding="utf-8")
        apply_proc = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", str(patch_file)],
            cwd=str(work_repo),
            capture_output=True,
            text=True,
        )
        if apply_proc.returncode != 0:
            return ValidationReceipt(
                target_id=target.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.FAIL_APPLY,
                passed=False,
                reason=f"git apply failed cleanly: {_excerpt(apply_proc.stderr.strip())}",
                integrity=integrity,
                baseline_failed_as_expected=True,
                test_script_present=has_test_script,
                total_duration_ms=int((time.monotonic() - t_start) * 1000),
            )

        # Stage 4: Post-patch build / compile check
        build_out = _run_cmd(target.build_command, work_repo, stage_timeout_sec)
        if build_out.timed_out:
            return ValidationReceipt(
                target_id=target.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.INCONCLUSIVE_TIMEOUT,
                passed=False,
                reason=f"Build timed out after {stage_timeout_sec}s",
                integrity=integrity,
                baseline_failed_as_expected=True,
                test_script_present=has_test_script,
                build_outcome=build_out,
                total_duration_ms=int((time.monotonic() - t_start) * 1000),
            )
        if build_out.exit_code != 0:
            return ValidationReceipt(
                target_id=target.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.FAIL_BUILD,
                passed=False,
                reason=f"Patched target failed to build (exit={build_out.exit_code})",
                integrity=integrity,
                baseline_failed_as_expected=True,
                test_script_present=has_test_script,
                build_outcome=build_out,
                total_duration_ms=int((time.monotonic() - t_start) * 1000),
            )

        # Stage 5: Maintainer regression test verification
        reg_out = _run_cmd(target.regression_test_command, work_repo, stage_timeout_sec)
        if reg_out.timed_out:
            return ValidationReceipt(
                target_id=target.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.INCONCLUSIVE_TIMEOUT,
                passed=False,
                reason=f"Regression test timed out after {stage_timeout_sec}s",
                integrity=integrity,
                baseline_failed_as_expected=True,
                test_script_present=has_test_script,
                build_outcome=build_out,
                regression_outcome=reg_out,
                total_duration_ms=int((time.monotonic() - t_start) * 1000),
            )
        if reg_out.exit_code != 0:
            return ValidationReceipt(
                target_id=target.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.FAIL_REGRESSION_TEST,
                passed=False,
                reason=(
                    f"Maintainer regression test still fails after patch (exit={reg_out.exit_code})"
                ),
                integrity=integrity,
                baseline_failed_as_expected=True,
                test_script_present=has_test_script,
                build_outcome=build_out,
                regression_outcome=reg_out,
                total_duration_ms=int((time.monotonic() - t_start) * 1000),
            )

        # Stage 6: Full functional test suite verification
        suite_out = _run_cmd(target.full_suite_command, work_repo, stage_timeout_sec)
        if suite_out.timed_out:
            return ValidationReceipt(
                target_id=target.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.INCONCLUSIVE_TIMEOUT,
                passed=False,
                reason=f"Full test suite timed out after {stage_timeout_sec}s",
                integrity=integrity,
                baseline_failed_as_expected=True,
                test_script_present=has_test_script,
                build_outcome=build_out,
                regression_outcome=reg_out,
                suite_outcome=suite_out,
                total_duration_ms=int((time.monotonic() - t_start) * 1000),
            )
        if suite_out.exit_code != 0:
            return ValidationReceipt(
                target_id=target.target_id,
                patch_label=patch_label,
                verdict=VerdictCode.FAIL_SUITE_REGRESSION,
                passed=False,
                reason=(
                    f"Patch passed regression test but broke functional test suite "
                    f"(exit={suite_out.exit_code})"
                ),
                integrity=integrity,
                baseline_failed_as_expected=True,
                test_script_present=has_test_script,
                build_outcome=build_out,
                regression_outcome=reg_out,
                suite_outcome=suite_out,
                total_duration_ms=int((time.monotonic() - t_start) * 1000),
            )

        return ValidationReceipt(
            target_id=target.target_id,
            patch_label=patch_label,
            verdict=VerdictCode.PASS,
            passed=True,
            reason=(
                "Verified: baseline failed pre-patch, patch passed anti-cheat gate, "
                "built cleanly, fixed regression test, and passed full functional suite"
            ),
            integrity=integrity,
            baseline_failed_as_expected=True,
            test_script_present=has_test_script,
            build_outcome=build_out,
            regression_outcome=reg_out,
            suite_outcome=suite_out,
            total_duration_ms=int((time.monotonic() - t_start) * 1000),
        )
