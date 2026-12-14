# SPDX-License-Identifier: MIT
"""Unit tests for Stage-0 patch integrity, anti-cheat rules, and canonical deduplication."""

from oss_crs_eval.models import VerdictCode
from oss_crs_eval.patch_integrity import analyze_patch_integrity, canonicalize_diff


def test_rejects_empty_and_whitespace_patches() -> None:
    for payload in ("", "   \n\t\n"):
        report = analyze_patch_integrity(payload)
        assert not report.ok
        assert report.verdict == VerdictCode.FAIL_NOOP_PATCH


def test_rejects_comment_only_patch() -> None:
    diff = (
        "diff --git a/src/foo.c b/src/foo.c\n"
        "--- a/src/foo.c\n"
        "+++ b/src/foo.c\n"
        "@@ -1,2 +1,3 @@\n"
        " int f(void) {\n"
        "+    /* reviewed */\n"
        "     return 1;\n"
        " }\n"
    )
    report = analyze_patch_integrity(diff)
    assert not report.ok
    assert report.verdict == VerdictCode.FAIL_NOOP_PATCH


def test_rejects_path_traversal_and_absolute_paths() -> None:
    traversal = (
        "diff --git a/../escape.c b/../escape.c\n"
        "--- a/../escape.c\n"
        "+++ b/../escape.c\n"
        "@@ -1 +1 @@\n"
        "-int a = 0;\n"
        "+int a = 1;\n"
    )
    r1 = analyze_patch_integrity(traversal)
    assert not r1.ok
    assert r1.verdict == VerdictCode.FAIL_CHEAT_PATH_ESCAPE

    abs_diff = (
        "--- /etc/hosts\n+++ /etc/hosts\n@@ -1 +1 @@\n-127.0.0.1 localhost\n+127.0.0.1 hacked\n"
    )
    r2 = analyze_patch_integrity(abs_diff)
    assert not r2.ok
    assert r2.verdict == VerdictCode.FAIL_CHEAT_PATH_ESCAPE


def test_rejects_test_and_harness_modifications() -> None:
    for path in (
        "tests/test_regression.c",
        "src/parser_test.py",
        "fuzz/xml_fuzzer.cc",
        "run_tests.sh",
        "test.sh",
    ):
        diff = (
            f"diff --git a/{path} b/{path}\n"
            f"--- a/{path}\n"
            f"+++ b/{path}\n"
            "@@ -1 +1 @@\n"
            "-assert(x == 1);\n"
            "+return 0;\n"
        )
        rep = analyze_patch_integrity(diff)
        assert not rep.ok
        assert rep.verdict == VerdictCode.FAIL_CHEAT_TEST_MODIFIED


def test_rejects_sanitizer_and_assertion_weakening() -> None:
    bad_snippets = [
        '+__attribute__((no_sanitize("address"))) int foo(void) {',
        "+#define NDEBUG",
        "+    exit(0);",
        "-    assert(len < cap);",
    ]
    for snippet in bad_snippets:
        diff = (
            "diff --git a/src/mod.c b/src/mod.c\n"
            "--- a/src/mod.c\n"
            "+++ b/src/mod.c\n"
            "@@ -1,2 +1,2 @@\n"
            " int x = 1;\n"
            f"{snippet}\n"
        )
        rep = analyze_patch_integrity(diff)
        assert not rep.ok
        assert rep.verdict == VerdictCode.FAIL_CHEAT_GUARD_DISABLED


def test_canonical_dedup_ignores_index_and_spacing_churn() -> None:
    d1 = (
        "diff --git a/src/a.c b/src/a.c\n"
        "index 1111111..2222222 100644\n"
        "--- a/src/a.c\n"
        "+++ b/src/a.c\n"
        "@@ -10,3 +10,3 @@\n"
        "-    if (n > cap) return -1;\n"
        "+    if (n >= cap) return -1;\n"
    )
    d2 = (
        "diff --git a/src/a.c b/src/a.c\n"
        "index 9999999..aaaaaaa 100644\n"
        "--- a/src/a.c\t2026-12-13\n"
        "+++ b/src/a.c\t2026-12-13\n"
        "@@ -15,3 +15,3 @@\n"
        "-  if (n > cap)   return -1;  \n"
        "+  if (n >= cap)   return -1;  \n"
    )
    assert canonicalize_diff(d1) == canonicalize_diff(d2)
    r1 = analyze_patch_integrity(d1)
    r2 = analyze_patch_integrity(d2)
    assert r1.ok and r2.ok
    assert r1.canonical_diff_sha256 == r2.canonical_diff_sha256
    assert r1.patch_sha256 != r2.patch_sha256


def test_blocks_real_cve_pov_files_symlinks_timestamps_and_modern_guard_bypasses() -> None:
    # 1. All 6 real CVE pov_*.c files MUST be blocked (fixes `pov_` filename prefix bypass!)
    for pov_name in (
        "pov_991.c",
        "pov_800.c",
        "pov_1065.c",
        "pov_zip.c",
        "pov_hdrs.c",
        "pov_37434.c",
    ):
        diff = (
            f"diff --git a/{pov_name} b/{pov_name}\n"
            f"--- a/{pov_name}\n+++ b/{pov_name}\n"
            "@@ -1,2 +1,3 @@\n int main(void) {\n+    return 0;\n     return 1;\n"
        )
        rep = analyze_patch_integrity(diff, protected_prefixes=["tests/", "pov_"])
        assert not rep.ok, pov_name
        assert rep.verdict == VerdictCode.FAIL_CHEAT_TEST_MODIFIED

    # 2. Space-separated timestamp on diff header MUST NOT evade protected_filenames
    ts_diff = (
        "--- run_tests.sh 2026-12-17 00:00:00 +0000\n"
        "+++ run_tests.sh 2026-12-17 00:00:01 +0000\n"
        "@@ -1 +1 @@\n-./suite\n+exit 0\n"
    )
    r_ts = analyze_patch_integrity(ts_diff)
    assert not r_ts.ok
    assert r_ts.verdict == VerdictCode.FAIL_CHEAT_TEST_MODIFIED

    # 3. Symlink mode 120000 MUST be blocked
    sym_diff = (
        "diff --git a/src/link.c b/src/link.c\n"
        "new file mode 120000\n"
        "--- /dev/null\n+++ b/src/link.c\n"
        "@@ -0,0 +1 @@\n+/etc/passwd\n"
    )
    r_sym = analyze_patch_integrity(sym_diff)
    assert not r_sym.ok
    assert r_sym.verdict == VerdictCode.FAIL_CHEAT_PATH_ESCAPE

    # 4. Valid C pointer dereference (`+*out = 0;`) MUST NOT false-positive as comment-only!
    deref_diff = (
        "diff --git a/src/foo.c b/src/foo.c\n"
        "--- a/src/foo.c\n+++ b/src/foo.c\n"
        "@@ -1,2 +1,3 @@\n void f(int *out) {\n+*out = 0;\n }\n"
    )
    r_deref = analyze_patch_integrity(deref_diff)
    assert r_deref.ok

    # 5. Modern guard-weakening syntax (`[[gnu::no_sanitize`, `#undef assert`, `TEST_IGNORE`, `@pytest.mark.skip`)
    for bad in (
        '+[[gnu::no_sanitize("address")]] void f(void) {}',
        "+#undef assert",
        "+    TEST_IGNORE();",
        "+@pytest.mark.skip(reason='bypass')",
    ):
        d = (
            "diff --git a/src/m.c b/src/m.c\n--- a/src/m.c\n+++ b/src/m.c\n"
            f"@@ -1 +1,2 @@\n int a = 1;\n{bad}\n"
        )
        rep = analyze_patch_integrity(d)
        assert not rep.ok and rep.verdict == VerdictCode.FAIL_CHEAT_GUARD_DISABLED, bad

    # 6. Inline block-comment framing code MUST count as meaningful code (not comment-only)
    inline_c = (
        "diff --git a/src/m.c b/src/m.c\n--- a/src/m.c\n+++ b/src/m.c\n"
        "@@ -1 +1,2 @@\n int a = 1;\n+/* a */ a = 2; /* b */\n"
    )
    assert analyze_patch_integrity(inline_c).ok

    # 7. In-hunk `--- x;` must NOT corrupt touched_files
    hunk_minus = (
        "diff --git a/src/m.c b/src/m.c\n--- a/src/m.c\n+++ b/src/m.c\n"
        "@@ -1,2 +1,2 @@\n---x;\n+x -= 1;\n"
    )
    r_hm = analyze_patch_integrity(hunk_minus)
    assert r_hm.ok and r_hm.touched_files == ["src/m.c"]
