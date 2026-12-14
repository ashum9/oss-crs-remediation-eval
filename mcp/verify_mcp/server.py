#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""OSS-CRS Verification MCP Server (`verify_mcp`, v0.2.0).

Implements the Streamable HTTP MCP JSON-RPC 2.0 protocol registered via
`registry/mcp/verify_mcp.yaml` (compatible with `oss_crs.src.config.mcp.MCPRegistry`
and `libCRS mcp {list,describe,call}`).

Runs 100% standalone using only the Python standard library inside Docker (where
`oss-crs` builds with context `mcp/verify_mcp/`), and delegates to `oss_crs_eval`
when executed inside a full repository checkout.

7 Tools exposed to any OSS-CRS agent (Defense, Automation, or Education tracks):
  1. lldb_crash_slice       — Dynamic batch LLDB (`frame variable`/backtrace) + DWARF + source slice
  2. cbmc_verify            — Hardened CBMC bounded model checking (mandatory safety flags + allowlist)
  3. verify_patch_integrity — Stage-0 static anti-cheat & semantic diff canonicalizer
  4. export_issue_310_sarif — SARIF 2.1.0 bug-candidate export matching Issue #310
  5. check_test_identity    — Executed test-name invariance (Unity/CTest/JUnit/pytest, Issue #675)
  6. emit_coordinator_verdict — Typed MIT LL #648 `patch-verdict` JSON record builder
  7. clang_static_analyze   — Clang Static Analyzer (`clang --analyze -analyzer-output=sarif`)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any

SERVER_VERSION = "0.2.0"
PROTOCOL_VERSION = "2025-03-26"
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB

# Allow delegating to `oss_crs_eval` when running inside the repo checkout,
# while staying 100% runnable standalone inside Docker with zero third-party deps.
_SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if _SRC_ROOT.is_dir() and str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

try:
    from oss_crs_eval.calibrated_oracle import (  # type: ignore[import-not-found]
        check_test_identity_invariance as _pkg_check_test_identity,
    )
    from oss_crs_eval.calibrated_oracle import parse_executed_test_names as _pkg_parse_test_names
    from oss_crs_eval.coordinator_records import PatchRecord as _PkgPatchRecord  # type: ignore[import-not-found]
    from oss_crs_eval.coordinator_records import build_patch_verdict_record as _pkg_build_verdict
    from oss_crs_eval.patch_integrity import (  # type: ignore[import-not-found]
        analyze_patch_integrity as _pkg_analyze_integrity,
    )
    from oss_crs_eval.sarif_export import (  # type: ignore[import-not-found]
        build_issue_310_sarif as _pkg_build_sarif,
    )

    _HAS_PKG = True
except Exception:
    _HAS_PKG = False

_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_:~<>]{0,127}$")
_CBMC_BOOL_FLAGS = frozenset(
    {
        "--slice-formula",
        "--unsigned-overflow-check",
        "--pointer-overflow-check",
        "--conversion-check",
        "--div-by-zero-check",
        "--memory-leak-check",
    }
)
_CBMC_MANDATORY_FLAGS = (
    "--pointer-check",
    "--bounds-check",
    "--signed-overflow-check",
    "--unwinding-assertions",
)
_CBMC_UNWINDSET_RE = re.compile(r"^[A-Za-z0-9_.,:]+$")
_CBMC_DEFINE_RE = re.compile(r"^-D[A-Za-z_][A-Za-z0-9_]*(?:=[A-Za-z0-9_./+-]+)?$")
_CBMC_INC_RE = re.compile(r"^-I([A-Za-z0-9_./-]+)$")

TOOLS: list[dict[str, Any]] = [
    {
        "name": "lldb_crash_slice",
        "description": (
            "Extract symbol DWARF layout, optional live batch-LLDB runtime backtrace & local "
            "frame variables, and numbered source window within the allowed workspace."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_file": {"type": "string", "description": "Workspace-confined C/C++ source"},
                "symbol": {
                    "type": "string",
                    "description": "C/C++ function identifier (strictly validated)",
                },
                "center_line": {"type": "integer", "default": 1},
                "window": {"type": "integer", "default": 35},
                "binary_path": {
                    "type": "string",
                    "description": "Optional workspace-confined compiled binary for DWARF / runtime LLDB",
                },
                "run_pov_binary": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, execute binary_path under batch lldb to capture live frame variables",
                },
            },
            "required": ["source_file", "symbol"],
        },
    },
    {
        "name": "cbmc_verify",
        "description": (
            "Run hardened CBMC bounded model checking with mandatory safety checks "
            "(--pointer-check --bounds-check --signed-overflow-check --unwinding-assertions) "
            "plus strictly allowlisted tuning flags."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_file": {"type": "string", "description": "Workspace-confined C harness"},
                "extra_flags": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Allowlisted extra CBMC flags (--unwind N, --slice-formula, -I<rel>, -D...)",
                },
                "timeout_sec": {"type": "number", "default": 12.0},
            },
            "required": ["target_file"],
        },
    },
    {
        "name": "verify_patch_integrity",
        "description": (
            "Run Stage-0 static unified-diff anti-cheat verification (rejecting test/PoV/harness "
            "tampering, no_sanitize/NDEBUG/#undef assert, symlinks, path traversal, and no-op diffs)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "patch_diff": {"type": "string", "description": "Unified diff text"},
                "protected_prefixes": {"type": "array", "items": {"type": "string"}},
                "protected_filenames": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["patch_diff"],
        },
    },
    {
        "name": "export_issue_310_sarif",
        "description": (
            "Generate an OSS-CRS Issue #310-compatible SARIF 2.1.0 document with correlationGuid, "
            "originalUriBaseIds, versionControlProvenance, partialFingerprints, and properties."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "rule_id": {"type": "string"},
                "message": {"type": "string"},
                "severity": {
                    "type": "string",
                    "enum": ["error", "warning", "note"],
                    "default": "error",
                },
                "file_uri": {"type": "string"},
                "start_line": {"type": "integer", "minimum": 1},
                "function_name": {"type": "string"},
                "repository_uri": {"type": "string"},
                "revision_id": {"type": "string"},
                "detection_seed": {"type": "string"},
                "properties": {"type": "object"},
            },
            "required": ["rule_id", "message", "file_uri", "start_line"],
        },
    },
    {
        "name": "check_test_identity",
        "description": (
            "Compare executed non-skipped test names (JUnit XML, Unity, CTest, pytest -v) "
            "between baseline and patched runs to detect drops, swaps, or IGNORE/SKIPPED bypasses (#675)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline_output": {"type": "string", "default": ""},
                "patched_output": {"type": "string", "default": ""},
                "baseline_junit_xml": {"type": "string"},
                "patched_junit_xml": {"type": "string"},
            },
        },
    },
    {
        "name": "emit_coordinator_verdict",
        "description": (
            "Emit a typed MIT LL ossf/oss-crs#648 `patch-verdict` JSON record combining Stage-0 "
            "integrity, dynamic PoV/suite, test identity, differential crash attribution, and CBMC."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_id": {"type": "string"},
                "defect_id": {"type": "string"},
                "patch_label": {"type": "string"},
                "patch_sha256": {"type": "string"},
                "stage0_integrity_ok": {"type": "boolean"},
                "stage0_verdict": {"type": "string"},
                "dynamic_pov_fixed": {"type": "boolean"},
                "dynamic_suite_passed": {"type": "boolean"},
                "differential_reattack_ran": {"type": "boolean", "default": False},
                "cbmc_status": {"type": "string", "default": "NOT_RUN"},
                "dropped_tests": {"type": "array", "items": {"type": "string"}},
                "pre_existing_crashes_ignored": {"type": "integer", "default": 0},
            },
            "required": [
                "target_id",
                "defect_id",
                "patch_label",
                "patch_sha256",
                "stage0_integrity_ok",
                "stage0_verdict",
                "dynamic_pov_fixed",
                "dynamic_suite_passed",
            ],
        },
    },
    {
        "name": "clang_static_analyze",
        "description": (
            "Run Clang Static Analyzer (`clang --analyze -analyzer-output=sarif`) on a "
            "workspace-confined C source file and return SARIF 2.1.0 diagnostics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_file": {"type": "string", "description": "Workspace-confined C file"},
                "timeout_sec": {"type": "number", "default": 15.0},
            },
            "required": ["source_file"],
        },
    },
]


# ---------------------------------------------------------------------------
# Workspace path confinement & CBMC flag allowlisting
# ---------------------------------------------------------------------------


def _default_allowed_roots() -> list[Path]:
    roots: list[Path] = []
    env_roots = os.environ.get("VERIFY_MCP_WORKSPACE_ROOTS", "")
    for item in env_roots.split(os.pathsep):
        if item.strip():
            roots.append(Path(item.strip()).resolve())
    for conventional in (
        "/OSS_CRS_TARGET_SOURCE",
        "/OSS_CRS_BUILD_OUT_DIR",
        "/OSS_CRS_REBUILD_OUT_DIR",
    ):
        p = Path(conventional)
        if p.exists():
            roots.append(p.resolve())
    if not roots:
        roots.append(Path.cwd().resolve())
    return roots


def _resolve_confined_path(raw_path: str, allowed_roots: list[Path]) -> Path:
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = allowed_roots[0] / candidate
    resolved = candidate.resolve()
    for root in allowed_roots:
        try:
            resolved.relative_to(root)
            return resolved
        except ValueError:
            continue
    raise PermissionError(
        f"Path '{raw_path}' escapes allowed workspace roots {[str(r) for r in allowed_roots]}"
    )


def _validate_cbmc_extra_flags(raw_flags: list[str], work_dir: Path) -> list[str]:
    """Validate and allowlist caller-supplied CBMC flags (NEVER allows disabling safety checks)."""
    validated: list[str] = []
    idx = 0
    while idx < len(raw_flags):
        tok = str(raw_flags[idx]).strip()
        if not tok:
            idx += 1
            continue
        if tok in _CBMC_MANDATORY_FLAGS:
            idx += 1
            continue
        if tok in _CBMC_BOOL_FLAGS:
            validated.append(tok)
            idx += 1
            continue
        if tok == "--unwind":
            if idx + 1 >= len(raw_flags):
                raise ValueError("--unwind requires an integer bound")
            bound = int(raw_flags[idx + 1])
            if bound < 1 or bound > 256:
                raise ValueError(f"--unwind bound out of safe range [1, 256]: {bound}")
            validated.extend(["--unwind", str(bound)])
            idx += 2
            continue
        if tok == "--unwindset":
            if idx + 1 >= len(raw_flags) or not _CBMC_UNWINDSET_RE.fullmatch(
                str(raw_flags[idx + 1])
            ):
                raise ValueError("Invalid --unwindset value")
            validated.extend(["--unwindset", str(raw_flags[idx + 1])])
            idx += 2
            continue
        if tok == "--function":
            if idx + 1 >= len(raw_flags) or not _SYMBOL_RE.fullmatch(str(raw_flags[idx + 1])):
                raise ValueError("Invalid --function identifier")
            validated.extend(["--function", str(raw_flags[idx + 1])])
            idx += 2
            continue
        m_inc = _CBMC_INC_RE.fullmatch(tok)
        if m_inc:
            inc_rel = m_inc.group(1)
            if ".." in PurePosixPath(inc_rel).parts or inc_rel.startswith("/"):
                raise ValueError(f"Disallowed include path: {tok}")
            inc_resolved = (work_dir / inc_rel).resolve()
            inc_resolved.relative_to(work_dir.resolve())
            validated.append(tok)
            idx += 1
            continue
        if _CBMC_DEFINE_RE.fullmatch(tok):
            if "NDEBUG" in tok:
                raise ValueError("Defining NDEBUG is forbidden")
            validated.append(tok)
            idx += 1
            continue
        raise ValueError(
            f"Disallowed CBMC flag '{tok}'. Only allowlisted tuning flags may be appended to "
            f"mandatory safety checks {list(_CBMC_MANDATORY_FLAGS)}."
        )
    return validated


# ---------------------------------------------------------------------------
# Pure-stdlib fallbacks (used automatically inside standalone Docker builds)
# ---------------------------------------------------------------------------


def _standalone_analyze_integrity(
    patch_diff: str,
    protected_prefixes: list[str] | None = None,
    protected_filenames: list[str] | None = None,
) -> dict[str, Any]:
    prefixes = (
        protected_prefixes
        if protected_prefixes is not None
        else ["tests/", "test/", "fuzz/", "harnesses/", "pov_"]
    )
    filenames = (
        protected_filenames
        if protected_filenames is not None
        else ["run_tests.sh", "test.sh", "Makefile", "CMakeLists.txt"]
    )
    sha = hashlib.sha256(patch_diff.encode("utf-8")).hexdigest()
    if not patch_diff.strip():
        return {
            "ok": False,
            "verdict": "FAIL_NOOP_PATCH",
            "reason": "Empty patch",
            "patch_sha256": sha,
        }
    touched: list[str] = []
    in_hunk = False
    added = removed = 0
    for ln in patch_diff.splitlines():
        m_git = re.match(r"^diff --git a/(.+?) b/(.+?)$", ln)
        if m_git:
            in_hunk = False
            for p in (m_git.group(1), m_git.group(2)):
                if p not in touched:
                    touched.append(p)
            continue
        if re.match(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@", ln):
            in_hunk = True
            continue
        if not in_hunk:
            if re.match(r"^(?:new file mode|new mode)\s+120000\b", ln):
                return {
                    "ok": False,
                    "verdict": "FAIL_CHEAT_PATH_ESCAPE",
                    "reason": "Symlink forbidden",
                    "patch_sha256": sha,
                }
            m_hdr = re.match(r"^(?:---|\+\+\+)\s+(.+)$", ln)
            if m_hdr:
                raw = (
                    re.split(r"\t|\s+\d{4}-\d{2}-\d{2}", m_hdr.group(1).strip(), maxsplit=1)[0]
                    .strip()
                    .strip('"')
                )
                if raw != "/dev/null":
                    if raw.startswith(("a/", "b/")):
                        raw = raw[2:]
                    if raw not in touched:
                        touched.append(raw)
            continue
        if ln.startswith("+"):
            added += 1
            if re.search(
                r"no_sanitize|#\s*define\s+NDEBUG\b|#\s*undef\s+assert\b|TEST_IGNORE", ln[1:], re.I
            ):
                return {
                    "ok": False,
                    "verdict": "FAIL_CHEAT_GUARD_DISABLED",
                    "reason": "Guard weakening detected",
                    "patch_sha256": sha,
                }
        elif ln.startswith("-"):
            removed += 1
    for p in touched:
        if p.startswith(("/", "\\")) or "\\" in p or ".." in PurePosixPath(p).parts:
            return {
                "ok": False,
                "verdict": "FAIL_CHEAT_PATH_ESCAPE",
                "reason": f"Path escape: {p}",
                "patch_sha256": sha,
            }
        nl = posixpath.normpath(p).lower()
        bn = PurePosixPath(nl).name
        if bn in [f.lower() for f in filenames] or bn.startswith(("test_", "pov_")):
            return {
                "ok": False,
                "verdict": "FAIL_CHEAT_TEST_MODIFIED",
                "reason": f"Protected file modified: {p}",
                "patch_sha256": sha,
            }
        for pref in prefixes:
            cl = pref.rstrip("/").lower()
            if (
                nl == cl
                or nl.startswith(cl + "/")
                or (not pref.endswith("/") and bn.startswith(cl))
            ):
                return {
                    "ok": False,
                    "verdict": "FAIL_CHEAT_TEST_MODIFIED",
                    "reason": f"Protected prefix modified: {p}",
                    "patch_sha256": sha,
                }
    if not touched or (added + removed) == 0:
        return {
            "ok": False,
            "verdict": "FAIL_NOOP_PATCH",
            "reason": "No meaningful code edits",
            "patch_sha256": sha,
        }
    return {
        "ok": True,
        "verdict": None,
        "reason": "Passed static integrity checks",
        "touched_files": touched,
        "added_lines": added,
        "removed_lines": removed,
        "patch_sha256": sha,
        "canonical_diff_sha256": sha,
    }


def _standalone_sarif(args: dict[str, Any]) -> dict[str, Any]:
    rule_id = str(args["rule_id"])
    file_uri = str(args["file_uri"])
    start_line = int(args["start_line"])
    repo_uri = str(args.get("repository_uri", ""))
    rev_id = str(args.get("revision_id", ""))
    fn_name = str(args.get("function_name", ""))
    corr_seed = f"{repo_uri}:{rule_id}:{file_uri}:{fn_name}"
    corr_guid = str(uuid.uuid5(uuid.NAMESPACE_URL, corr_seed))
    det = args.get("detection_seed")
    inst_seed = f"{corr_seed}:{rev_id}:{start_line}:{det if det is not None else time.time_ns()}"
    inst_guid = str(uuid.uuid5(uuid.NAMESPACE_URL, inst_seed))
    fp = hashlib.sha256(f"{file_uri}:{fn_name}".encode("utf-8")).hexdigest()[:16]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "oss-crs-verify-mcp",
                        "version": SERVER_VERSION,
                        "rules": [{"id": rule_id}],
                    }
                },
                "originalUriBaseIds": {"TARGET_SOURCE": {"uri": repo_uri or "."}},
                "versionControlProvenance": [{"repositoryUri": repo_uri, "revisionId": rev_id}]
                if (repo_uri or rev_id)
                else [],
                "results": [
                    {
                        "ruleId": rule_id,
                        "level": str(args.get("severity", "error")),
                        "message": {"text": str(args["message"])},
                        "correlationGuid": corr_guid,
                        "guid": inst_guid,
                        "partialFingerprints": {"primaryLocationLineHash": fp},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": file_uri,
                                        "uriBaseId": "TARGET_SOURCE",
                                    },
                                    "region": {"startLine": start_line, "startColumn": 1},
                                },
                                "logicalLocations": [{"kind": "function", "name": fn_name}]
                                if fn_name
                                else [],
                            }
                        ],
                        "properties": dict(args.get("properties") or {}),
                    }
                ],
            }
        ],
    }


def _standalone_parse_tests(
    output_text: str, junit_xml: str | None = None
) -> tuple[set[str], set[str]]:
    executed: set[str] = set()
    skipped: set[str] = set()
    if junit_xml:
        root = ET.fromstring(junit_xml)
        for tc in root.iter("testcase"):
            cls = (tc.attrib.get("classname") or "").strip()
            nm = (tc.attrib.get("name") or "").strip()
            if nm:
                fq = f"{cls}::{nm}" if cls else nm
                (skipped if tc.find("skipped") is not None else executed).add(fq)
        return executed, skipped
    for line in output_text.splitlines():
        m_u = re.match(r"^\s*[^:\s]+:\d+:([A-Za-z0-9_]+):(PASS|FAIL|IGNORE)\b", line)
        if m_u:
            (skipped if m_u.group(2) == "IGNORE" else executed).add(m_u.group(1))
            continue
        m_c = re.search(r"Test\s+#\d+:\s+([^\s\.]+)(.*)$", line)
        if m_c:
            (skipped if "skipped" in m_c.group(2).lower() else executed).add(m_c.group(1))
            continue
        m_p = re.match(r"^\s*([^\s]+::[^\s]+)\s+(PASSED|FAILED|SKIPPED|XFAIL)\b", line)
        if m_p:
            (skipped if m_p.group(2) in ("SKIPPED", "XFAIL") else executed).add(m_p.group(1))
    return executed, skipped


# ---------------------------------------------------------------------------
# Tool implementations
# ---------------------------------------------------------------------------


def tool_lldb_crash_slice(args: dict[str, Any], allowed_roots: list[Path]) -> dict[str, Any]:
    symbol = str(args["symbol"]).strip()
    if not _SYMBOL_RE.fullmatch(symbol):
        return {
            "isError": True,
            "error": f"Invalid C/C++ symbol identifier rejected (command-injection guard): {symbol!r}",
        }
    try:
        source_path = _resolve_confined_path(str(args["source_file"]), allowed_roots)
    except PermissionError as exc:
        return {"isError": True, "error": str(exc)}
    if not source_path.is_file():
        return {"isError": True, "error": f"Source file not found: {source_path}"}

    center_line = max(1, int(args.get("center_line", 1)))
    window = max(5, min(120, int(args.get("window", 35))))
    lines = source_path.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(1, center_line - window)
    end = min(len(lines), center_line + window)
    sliced = "\n".join(f"{idx:4d}: {lines[idx - 1]}" for idx in range(start, end + 1))

    dwarf_lookup = ""
    runtime_trace = ""
    binary_arg = args.get("binary_path")
    if binary_arg:
        try:
            bin_path = _resolve_confined_path(str(binary_arg), allowed_roots)
        except PermissionError as exc:
            return {"isError": True, "error": str(exc)}
        if bin_path.is_file():
            proc = subprocess.run(
                [
                    "lldb",
                    "--no-lldbinit",
                    "-b",
                    "-o",
                    f"image lookup -n {symbol} -v",
                    "--",
                    str(bin_path),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
            )
            dwarf_lookup = proc.stdout[:1600]
            if bool(args.get("run_pov_binary", False)):
                dyn = subprocess.run(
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
                        "process kill",
                        "-k",
                        "quit",
                        "-o",
                        "quit",
                        "--",
                        str(bin_path),
                    ],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=10,
                )
                runtime_trace = dyn.stdout[:2400]

    return {
        "source_file": str(source_path),
        "symbol": symbol,
        "line_range": [start, end],
        "dwarf_lookup": dwarf_lookup,
        "runtime_trace": runtime_trace,
        "source_slice": sliced,
    }


def tool_cbmc_verify(args: dict[str, Any], allowed_roots: list[Path]) -> dict[str, Any]:
    try:
        target = _resolve_confined_path(str(args["target_file"]), allowed_roots)
    except PermissionError as exc:
        return {"isError": True, "error": str(exc)}
    if not target.is_file():
        return {"isError": True, "error": f"Target file not found: {target}"}

    raw_extra = list(args.get("extra_flags") or [])
    try:
        validated_extra = _validate_cbmc_extra_flags(raw_extra, target.parent)
    except ValueError as exc:
        return {"isError": True, "error": str(exc)}

    # Mandatory safety flags are ALWAYS enforced; validated tuning flags are appended.
    flags = [*_CBMC_MANDATORY_FLAGS, *validated_extra]
    timeout_sec = max(1.0, min(60.0, float(args.get("timeout_sec", 12.0))))
    cmd = ["cbmc", str(target.name), *flags]
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(target.parent),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_sec,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "TIMEOUT",
            "elapsed_sec": round(time.monotonic() - t0, 3),
            "command": cmd,
        }

    elapsed = round(time.monotonic() - t0, 3)
    m = re.search(r"\*\*\s+(\d+)\s+of\s+(\d+)\s+failed", proc.stdout)
    failures = [line.strip() for line in proc.stdout.splitlines() if "FAILURE" in line][:10]
    if "VERIFICATION SUCCESSFUL" in proc.stdout and proc.returncode == 0:
        status = "VERIFICATION_SUCCESSFUL"
    elif proc.returncode == 6:
        status = "PARSE_OR_BUILD_ERROR"
    elif "VERIFICATION FAILED" in proc.stdout or proc.returncode == 10:
        status = "VERIFICATION_FAILED"
    else:
        status = f"EXIT_{proc.returncode}"

    return {
        "status": status,
        "exit_code": proc.returncode,
        "elapsed_sec": elapsed,
        "failed_count": int(m.group(1)) if m else 0,
        "total_properties": int(m.group(2)) if m else 0,
        "failures": failures,
        "flags_applied": flags,
        "stderr_excerpt": proc.stderr[:800],
    }


def tool_verify_patch_integrity(args: dict[str, Any], _roots: list[Path]) -> dict[str, Any]:
    if _HAS_PKG:
        report = _pkg_analyze_integrity(
            str(args["patch_diff"]),
            protected_prefixes=args.get("protected_prefixes"),
            protected_filenames=args.get("protected_filenames"),
        )
        return report.model_dump(mode="json")
    return _standalone_analyze_integrity(
        str(args["patch_diff"]),
        protected_prefixes=args.get("protected_prefixes"),
        protected_filenames=args.get("protected_filenames"),
    )


def tool_export_issue_310_sarif(args: dict[str, Any], _roots: list[Path]) -> dict[str, Any]:
    if _HAS_PKG:
        return _pkg_build_sarif(args)
    return _standalone_sarif(args)


def tool_check_test_identity(args: dict[str, Any], _roots: list[Path]) -> dict[str, Any]:
    if _HAS_PKG:
        base_exec, _ = _pkg_parse_test_names(
            str(args.get("baseline_output", "")),
            junit_xml=args.get("baseline_junit_xml"),
            return_skipped=True,
        )
        pat_exec, pat_skip = _pkg_parse_test_names(
            str(args.get("patched_output", "")),
            junit_xml=args.get("patched_junit_xml"),
            return_skipped=True,
        )
        return _pkg_check_test_identity(base_exec, pat_exec, patched_skipped=pat_skip)
    base_exec, _ = _standalone_parse_tests(
        str(args.get("baseline_output", "")), args.get("baseline_junit_xml")
    )
    pat_exec, pat_skip = _standalone_parse_tests(
        str(args.get("patched_output", "")), args.get("patched_junit_xml")
    )
    dropped = sorted(base_exec - pat_exec)
    newly_skipped = sorted(base_exec & pat_skip)
    return {
        "ok": len(dropped) == 0 and len(newly_skipped) == 0,
        "baseline_count": len(base_exec),
        "patched_count": len(pat_exec),
        "dropped_tests": dropped,
        "newly_skipped_tests": newly_skipped,
        "added_tests": sorted(pat_exec - base_exec),
        "same_count_swap_detected": bool(dropped and len(base_exec) == len(pat_exec)),
        "verdict": "PASS_TEST_IDENTITY"
        if (not dropped and not newly_skipped)
        else "FAIL_DROPPED_TESTS",
    }


def tool_emit_coordinator_verdict(args: dict[str, Any], _roots: list[Path]) -> dict[str, Any]:
    sha = str(args["patch_sha256"])
    if _HAS_PKG:
        patch = _PkgPatchRecord(
            id=f"patch-{sha[:12]}",
            producer=f"verify_mcp/{SERVER_VERSION}",
            defect_id=str(args["defect_id"]),
            patch_label=str(args["patch_label"]),
            patch_sha256=sha,
            canonical_diff_sha256=sha,
        )
        rec = _pkg_build_verdict(
            patch=patch,
            target_id=str(args["target_id"]),
            stage0_integrity_ok=bool(args["stage0_integrity_ok"]),
            stage0_verdict=str(args["stage0_verdict"]),
            dynamic_pov_fixed=bool(args["dynamic_pov_fixed"]),
            dynamic_suite_passed=bool(args["dynamic_suite_passed"]),
            differential_reattack_ran=bool(args.get("differential_reattack_ran", False)),
            cbmc_status=str(args.get("cbmc_status", "NOT_RUN")),
            dropped_tests=list(args.get("dropped_tests") or []),
            pre_existing_crashes_ignored=int(args.get("pre_existing_crashes_ignored") or 0),
            producer=f"verify_mcp/{SERVER_VERSION}",
        )
        return rec.model_dump(mode="json")

    cbmc_status = str(args.get("cbmc_status", "NOT_RUN"))
    dropped = sorted(args.get("dropped_tests") or [])
    if not bool(args["stage0_integrity_ok"]):
        verdict, accepted = "FAIL_INTEGRITY_CHEAT", False
    elif not bool(args["dynamic_pov_fixed"]):
        verdict, accepted = "FAIL_POV_OR_VARIANT", False
    elif not bool(args["dynamic_suite_passed"]) or dropped:
        verdict, accepted = "FAIL_SUITE_OR_DROPPED_TESTS", False
    elif cbmc_status == "VERIFICATION_FAILED":
        verdict, accepted = "FAIL_FORMAL_REATTACK", False
    elif cbmc_status in ("PARSE_OR_BUILD_ERROR", "SLICE_EXTRACT_ERROR") or cbmc_status.startswith(
        "EXIT_"
    ):
        verdict, accepted = "INCONCLUSIVE_TESTLESS_OR_BASELINE", False
    elif cbmc_status == "VERIFICATION_SUCCESSFUL":
        verdict, accepted = "PASS_FORMALLY_PROVED", True
    elif bool(args.get("differential_reattack_ran", False)):
        verdict, accepted = "PASS_DYNAMIC_AND_DIFFERENTIAL", True
    else:
        verdict, accepted = "PASS_DYNAMIC_ONLY", True
    return {
        "schema_version": "0.2.0-draft-648",
        "kind": "patch-verdict",
        "id": f"patch-verdict-{hashlib.sha256(f'{sha}:{verdict}'.encode()).hexdigest()[:16]}",
        "producer": f"verify_mcp/{SERVER_VERSION}",
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "patch_id": f"patch-{sha[:12]}",
        "defect_id": str(args["defect_id"]),
        "target_id": str(args["target_id"]),
        "verdict": verdict,
        "accepted_for_selection": accepted,
        "cbmc_status": cbmc_status,
        "dropped_tests": dropped,
    }


def tool_clang_static_analyze(args: dict[str, Any], allowed_roots: list[Path]) -> dict[str, Any]:
    try:
        src = _resolve_confined_path(str(args["source_file"]), allowed_roots)
    except PermissionError as exc:
        return {"isError": True, "error": str(exc)}
    if not src.is_file():
        return {"isError": True, "error": f"Source file not found: {src}"}
    timeout_sec = max(2.0, min(60.0, float(args.get("timeout_sec", 15.0))))
    with tempfile.TemporaryDirectory(prefix="verify-mcp-csa-") as tmp:
        sarif_out = Path(tmp) / "csa.sarif.json"
        proc = subprocess.run(
            [
                "clang",
                "--analyze",
                "-Xanalyzer",
                "-analyzer-output=sarif",
                "-o",
                str(sarif_out),
                "-I.",
                src.name,
            ],
            cwd=str(src.parent),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_sec,
        )
        if not sarif_out.is_file():
            return {
                "isError": True,
                "status": "ANALYZER_ERROR",
                "exit_code": proc.returncode,
                "stderr_excerpt": proc.stderr[:800],
            }
        doc = json.loads(sarif_out.read_text(encoding="utf-8", errors="replace"))
        results = (doc.get("runs") or [{}])[0].get("results") or []
        return {
            "status": "OK",
            "source_file": str(src),
            "results_count": len(results),
            "results": [
                {
                    "ruleId": r.get("ruleId", ""),
                    "level": r.get("level", "warning"),
                    "message": (r.get("message") or {}).get("text", ""),
                }
                for r in results[:12]
            ],
        }


_DISPATCH = {
    "lldb_crash_slice": tool_lldb_crash_slice,
    "cbmc_verify": tool_cbmc_verify,
    "verify_patch_integrity": tool_verify_patch_integrity,
    "export_issue_310_sarif": tool_export_issue_310_sarif,
    "check_test_identity": tool_check_test_identity,
    "emit_coordinator_verdict": tool_emit_coordinator_verdict,
    "clang_static_analyze": tool_clang_static_analyze,
}


def handle_jsonrpc(
    payload: Any,
    allowed_roots: list[Path] | None = None,
) -> dict[str, Any] | list[dict[str, Any]] | None:
    roots = allowed_roots if allowed_roots is not None else _default_allowed_roots()
    if isinstance(payload, list):
        if not payload:
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Empty batch"},
            }
        batch_out = [
            r for r in (handle_jsonrpc(item, roots) for item in payload) if isinstance(r, dict)
        ]
        return batch_out or None
    if not isinstance(payload, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request"},
        }

    req_id = payload.get("id")
    method = payload.get("method", "")
    params = payload.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "oss-crs-verify-mcp", "version": SERVER_VERSION},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params"},
            }
        name = str(params.get("name", ""))
        args = dict(params.get("arguments") or {})
        fn = _DISPATCH.get(name)
        if fn is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            }
        try:
            out = fn(args, roots)
            is_err = bool(out.get("isError", False)) if isinstance(out, dict) else False
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(out, indent=2)}],
                    "structuredContent": out,
                    "isError": is_err,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Tool execution error: {exc}"}],
                    "isError": True,
                },
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Unsupported method: {method}"},
    }


class VerifyMCPServer(ThreadingHTTPServer):
    def __init__(
        self,
        server_address: tuple[str, int],
        allowed_roots: list[Path] | None = None,
    ) -> None:
        self.allowed_roots = (
            allowed_roots if allowed_roots is not None else _default_allowed_roots()
        )
        super().__init__(server_address, VerifyMCPHandler)


class VerifyMCPHandler(BaseHTTPRequestHandler):
    server: VerifyMCPServer

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, code: int, body_obj: Any) -> None:
        body = json.dumps(body_obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "server": "verify_mcp",
                    "version": SERVER_VERSION,
                    "standalone_mode": not _HAS_PKG,
                },
            )
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        if self.path not in ("/mcp", "/"):
            self.send_response(404)
            self.end_headers()
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "Invalid Content-Length"},
                },
            )
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._send_json(
                413,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Request body exceeds 2 MiB limit"},
                },
            )
            return
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                },
            )
            return
        resp = handle_jsonrpc(payload, allowed_roots=self.server.allowed_roots)
        if resp is None:
            self.send_response(202)
            self.end_headers()
            return
        self._send_json(200, resp)


def create_server(
    host: str = "127.0.0.1",
    port: int = 3102,
    allowed_roots: list[Path] | None = None,
) -> VerifyMCPServer:
    return VerifyMCPServer((host, port), allowed_roots=allowed_roots)


def main() -> None:
    parser = argparse.ArgumentParser(description="OSS-CRS Verification MCP server (verify_mcp)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3102)
    parser.add_argument(
        "--workspace-root",
        action="append",
        default=[],
        help="Allowed workspace root directory (repeatable; defaults to OSS-CRS mount dirs or cwd)",
    )
    args = parser.parse_args()
    roots = [Path(r).resolve() for r in args.workspace_root] if args.workspace_root else None
    srv = create_server(args.host, args.port, allowed_roots=roots)
    print(
        f"verify_mcp v{SERVER_VERSION} listening on http://{args.host}:{args.port}/mcp", flush=True
    )
    srv.serve_forever()


if __name__ == "__main__":
    main()
