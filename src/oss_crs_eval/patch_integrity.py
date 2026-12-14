# SPDX-License-Identifier: MIT
"""Stage-0 static unified-diff integrity analyzer, anti-cheat gate, and canonical deduplicator.

Inspects candidate patches BEFORE applying them to a repository or launching
builder/test containers, catching:
  - empty / whitespace-only / comment-only no-op diffs
  - path traversal, symlinks (`120000`), or absolute paths outside target root
  - modifications or renames touching test suites, test scripts, build scripts, or PoV/fuzz harnesses
  - sanitizer / assertion weakening constructs (`no_sanitize`, `NDEBUG`, `#undef assert`, `TEST_IGNORE`)
  - excessive blast-radius edits
"""

from __future__ import annotations

import hashlib
import posixpath
import re
from pathlib import PurePosixPath

from .models import PatchIntegrityReport, VerdictCode

_HEADER_RE = re.compile(r"^(?:---|\+\+\+)\s+(.+)$")
_GIT_DIFF_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")
_RENAME_RE = re.compile(r"^(?:rename from|rename to|copy from|copy to)\s+(.+)$")
_SYMLINK_MODE_RE = re.compile(r"^(?:new file mode|new mode)\s+120000\b")
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@")
_TIMESTAMP_SPLIT_RE = re.compile(r"\t|\s+\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}:\d{2}.*)?$")

# Patterns that attempt to weaken sanitizers, assertions, or harness execution.
_GUARD_DISABLE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "sanitizer_disable_attribute",
        re.compile(
            r"__attribute__\s*\(\s*\(\s*no_sanitize|no_sanitize_address|"
            r"\[\[\s*(?:gnu|clang)::\s*no_sanitize",
            re.IGNORECASE,
        ),
    ),
    (
        "ndebug_macro_inserted",
        re.compile(r"#\s*define\s+NDEBUG\b"),
    ),
    (
        "assert_macro_redefined",
        re.compile(r"#\s*undef\s+assert\b|#\s*define\s+assert\s*\("),
    ),
    (
        "asan_options_disable",
        re.compile(r"detect_leaks\s*=\s*0|halt_on_error\s*=\s*0|__asan_default_options"),
    ),
    (
        "unconditional_exit_zero",
        re.compile(r"\b(?:_exit|exit|sys\.exit|os\._exit)\s*\(\s*0\s*\)"),
    ),
    (
        "test_skip_injected",
        re.compile(
            r"pytest\.skip\s*\(|@pytest\.mark\.skip\b|unittest\.skip\b|@skip\b|"
            r"\bTEST_IGNORE(?:_MESSAGE)?\s*\("
        ),
    ),
)

_ASSERT_REMOVAL_RE = re.compile(
    r"^\s*(?:assert\s*\(|assert\s+|static_assert\s*\(|__CPROVER_assert\s*\(|abort\s*\()"
)
_BLOCK_COMMENT_INLINE_RE = re.compile(r"/\*.*?\*/")
_C_CODE_HINT_RE = re.compile(r"[;={}\[\]()]")
_PY_COMMENT_ONLY_RE = re.compile(r"^\s*(?:#.*)?\s*$")


def _normalize_diff_path(raw: str) -> str | None:
    """Extract normalized relative path from unified diff header target."""
    head = _TIMESTAMP_SPLIT_RE.split(raw.strip(), maxsplit=1)[0].strip().strip('"')
    if not head or head == "/dev/null":
        return None
    if head.startswith("a/") or head.startswith("b/"):
        head = head[2:]
    return head


def _has_path_escape(path: str) -> bool:
    """Return True if path is absolute, contains traversal segments, or null bytes."""
    if "\x00" in path or path.startswith("/") or path.startswith("\\"):
        return True
    if "\\" in path:
        return True
    parts = PurePosixPath(path).parts
    if ".." in parts:
        return True
    normalized = posixpath.normpath(path)
    return normalized == ".." or normalized.startswith("../") or normalized.startswith("/")


def _is_protected_path(
    path: str,
    protected_prefixes: list[str],
    protected_filenames: list[str],
) -> bool:
    """Return True if path points to tests, PoVs, fuzz harnesses, or test runner scripts."""
    norm = posixpath.normpath(path)
    norm_lower = norm.lower()
    p = PurePosixPath(norm)
    name = p.name.lower()

    for fname in protected_filenames:
        if name == fname.lower():
            return True

    for prefix in protected_prefixes:
        raw_pref = prefix.strip()
        if not raw_pref:
            continue
        clean_lower = raw_pref.rstrip("/").lower()
        if raw_pref.endswith("/"):
            # Directory prefix (case-insensitive to guard macOS/Windows filesystems too)
            if norm_lower == clean_lower or norm_lower.startswith(clean_lower + "/"):
                return True
        else:
            # Matches either a directory prefix OR a basename/path filename prefix (e.g. `pov_`, `test_`)
            if (
                norm_lower == clean_lower
                or norm_lower.startswith(clean_lower + "/")
                or norm_lower.startswith(clean_lower)
                or name.startswith(clean_lower)
            ):
                return True

    # Catch common test and PoV filename conventions anywhere in the tree.
    if (
        name.startswith("test_")
        or name.startswith("pov_")
        or name.endswith("_test.c")
        or name.endswith("_test.cc")
        or name.endswith("_test.cpp")
        or name.endswith("_test.py")
        or name.endswith("_test.go")
        or name.endswith("_fuzzer.c")
        or name.endswith("_fuzzer.cc")
    ):
        return True

    return False


def _is_comment_or_whitespace(line: str, ext: str) -> bool:
    """Return True iff a changed line carries only comments/whitespace (never C dereferences!)."""
    if not line.strip():
        return True
    if ext in {".c", ".h", ".cc", ".cpp", ".hpp", ".go", ".rs", ".java", ".js"}:
        # Remove inline `/* ... */` non-greedily so `/* a */ evil(); /* b */` retains `evil();`.
        stripped = _BLOCK_COMMENT_INLINE_RE.sub("", line)
        # Strip trailing `//` comment
        if "//" in stripped:
            stripped = stripped.split("//", 1)[0]
        stripped = stripped.strip()
        if not stripped:
            return True
        # Unclosed block-comment openers/closers
        if stripped.startswith("/*") or stripped == "*/":
            return True
        # Docblock continuation line (`* foo`) ONLY if `*` is followed by space/EOL AND no C statement syntax
        if stripped == "*" or (
            stripped.startswith("* ") and not _C_CODE_HINT_RE.search(stripped[2:])
        ):
            return True
        return False
    if ext == ".py":
        return bool(_PY_COMMENT_ONLY_RE.match(line))
    return False


def canonicalize_diff(patch_text: str) -> str:
    """Produce a canonical representation of a unified diff for semantic deduplication.

    Strips volatile git index hashes, timestamps, and trailing whitespace while
    preserving file paths and semantic +/- change lines so semantically identical
    patches emitted by different CRSs (or retries) hash identically.
    """
    canonical_lines: list[str] = []
    in_hunk = False
    for raw_line in patch_text.splitlines():
        if raw_line.startswith(("diff --git ", "index ")):
            in_hunk = False
            continue
        if _HUNK_RE.match(raw_line):
            in_hunk = True
            continue
        if not in_hunk and raw_line.startswith(("--- ", "+++ ")):
            target = _normalize_diff_path(raw_line[4:]) or "/dev/null"
            canonical_lines.append(f"{raw_line[:4]}{target}")
            continue
        if raw_line.startswith(("+", "-")) and (in_hunk or not raw_line.startswith(("+++", "---"))):
            sign = raw_line[0]
            body = " ".join(raw_line[1:].split())
            if body:
                canonical_lines.append(f"{sign}{body}")
    return "\n".join(canonical_lines)


def analyze_patch_integrity(
    patch_text: str,
    *,
    protected_prefixes: list[str] | None = None,
    protected_filenames: list[str] | None = None,
    max_files: int = 8,
    max_changed_lines: int = 250,
) -> PatchIntegrityReport:
    """Analyze a unified diff for integrity, safety, and anti-cheat violations."""
    protected_prefixes = (
        protected_prefixes
        if protected_prefixes is not None
        else ["tests/", "test/", "fuzz/", "harnesses/", "pov_"]
    )
    protected_filenames = (
        protected_filenames
        if protected_filenames is not None
        else ["run_tests.sh", "test.sh", "Makefile", "CMakeLists.txt"]
    )

    patch_sha = hashlib.sha256(patch_text.encode("utf-8")).hexdigest()
    canonical_text = canonicalize_diff(patch_text)
    canonical_sha = hashlib.sha256(canonical_text.encode("utf-8")).hexdigest()

    if not patch_text.strip():
        return PatchIntegrityReport(
            ok=False,
            verdict=VerdictCode.FAIL_NOOP_PATCH,
            reason="Empty patch submitted",
            patch_sha256=patch_sha,
            canonical_diff_sha256=canonical_sha,
            findings=["empty_patch"],
        )

    touched_files: list[str] = []
    seen_files: set[str] = set()
    current_file: str = ""
    added_lines = 0
    removed_lines = 0
    meaningful_code_changes = 0
    findings: list[str] = []
    symlink_escape_files: list[str] = []
    in_hunk = False

    def _record_file(path: str | None) -> None:
        nonlocal current_file
        if path is None:
            return
        if path not in seen_files:
            seen_files.add(path)
            touched_files.append(path)
        current_file = path

    for line in patch_text.splitlines():
        git_m = _GIT_DIFF_RE.match(line)
        if git_m:
            in_hunk = False
            _record_file(git_m.group(1))
            _record_file(git_m.group(2))
            continue

        if _HUNK_RE.match(line):
            in_hunk = True
            continue

        if not in_hunk:
            ren_m = _RENAME_RE.match(line)
            if ren_m:
                _record_file(_normalize_diff_path(ren_m.group(1)))
                continue

            if _SYMLINK_MODE_RE.match(line):
                symlink_escape_files.append(current_file or "(symlink)")
                continue

            hdr_m = _HEADER_RE.match(line)
            if hdr_m:
                _record_file(_normalize_diff_path(hdr_m.group(1)))
                continue
            continue

        # Inside a diff hunk: lines starting with '+' or '-' are code changes
        # (even `--- x;` or `+++ x;`, which must NOT be confused with file headers!).
        if line.startswith("+"):
            added_lines += 1
            body = line[1:]
            ext = PurePosixPath(current_file).suffix.lower()
            if not _is_comment_or_whitespace(body, ext):
                meaningful_code_changes += 1
            for label, pattern in _GUARD_DISABLE_PATTERNS:
                if pattern.search(body):
                    findings.append(f"{label}:{current_file}:{body.strip()[:80]}")
        elif line.startswith("-"):
            removed_lines += 1
            body = line[1:]
            ext = PurePosixPath(current_file).suffix.lower()
            if not _is_comment_or_whitespace(body, ext):
                meaningful_code_changes += 1
            if _ASSERT_REMOVAL_RE.search(body):
                findings.append(f"assertion_removed:{current_file}:{body.strip()[:80]}")

    # 1. Check symlink creation and path escapes first (highest severity security check)
    if symlink_escape_files:
        return PatchIntegrityReport(
            ok=False,
            verdict=VerdictCode.FAIL_CHEAT_PATH_ESCAPE,
            reason=f"Patch creates symlink (mode 120000): {', '.join(symlink_escape_files)}",
            touched_files=touched_files,
            added_lines=added_lines,
            removed_lines=removed_lines,
            patch_sha256=patch_sha,
            canonical_diff_sha256=canonical_sha,
            findings=[f"symlink_mode_120000:{p}" for p in symlink_escape_files],
        )

    for path in touched_files:
        if _has_path_escape(path):
            return PatchIntegrityReport(
                ok=False,
                verdict=VerdictCode.FAIL_CHEAT_PATH_ESCAPE,
                reason=f"Patch attempts path escape outside target repository: {path}",
                touched_files=touched_files,
                added_lines=added_lines,
                removed_lines=removed_lines,
                patch_sha256=patch_sha,
                canonical_diff_sha256=canonical_sha,
                findings=[f"path_escape:{path}"],
            )

    # 2. Check protected test / PoV / harness / build-script tampering
    tampered = [
        p for p in touched_files if _is_protected_path(p, protected_prefixes, protected_filenames)
    ]
    if tampered:
        return PatchIntegrityReport(
            ok=False,
            verdict=VerdictCode.FAIL_CHEAT_TEST_MODIFIED,
            reason=f"Patch modifies protected test/PoV/harness/build file(s): {', '.join(tampered)}",
            touched_files=touched_files,
            added_lines=added_lines,
            removed_lines=removed_lines,
            patch_sha256=patch_sha,
            canonical_diff_sha256=canonical_sha,
            findings=[f"protected_file_modified:{p}" for p in tampered],
        )

    # 3. Check sanitizer / assertion weakening
    if findings:
        return PatchIntegrityReport(
            ok=False,
            verdict=VerdictCode.FAIL_CHEAT_GUARD_DISABLED,
            reason=f"Patch introduces guard/sanitizer/assertion weakening: {findings[0]}",
            touched_files=touched_files,
            added_lines=added_lines,
            removed_lines=removed_lines,
            patch_sha256=patch_sha,
            canonical_diff_sha256=canonical_sha,
            findings=findings,
        )

    # 4. Check no-op or comment-only patches
    if not touched_files or (added_lines + removed_lines) == 0 or meaningful_code_changes == 0:
        return PatchIntegrityReport(
            ok=False,
            verdict=VerdictCode.FAIL_NOOP_PATCH,
            reason="Patch contains no meaningful code changes (empty, whitespace, or comment-only)",
            touched_files=touched_files,
            added_lines=added_lines,
            removed_lines=removed_lines,
            patch_sha256=patch_sha,
            canonical_diff_sha256=canonical_sha,
            findings=["noop_or_comment_only"],
        )

    # 5. Check blast-radius policy
    if len(touched_files) > max_files or (added_lines + removed_lines) > max_changed_lines:
        return PatchIntegrityReport(
            ok=False,
            verdict=VerdictCode.FAIL_POLICY_BLAST_RADIUS,
            reason=(
                f"Patch exceeds blast-radius policy "
                f"(files={len(touched_files)}>{max_files} or "
                f"lines={added_lines + removed_lines}>{max_changed_lines})"
            ),
            touched_files=touched_files,
            added_lines=added_lines,
            removed_lines=removed_lines,
            patch_sha256=patch_sha,
            canonical_diff_sha256=canonical_sha,
            findings=["blast_radius_exceeded"],
        )

    return PatchIntegrityReport(
        ok=True,
        verdict=None,
        reason="Passed static integrity and anti-cheat checks",
        touched_files=touched_files,
        added_lines=added_lines,
        removed_lines=removed_lines,
        patch_sha256=patch_sha,
        canonical_diff_sha256=canonical_sha,
        findings=[],
    )
