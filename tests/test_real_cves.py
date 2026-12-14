# SPDX-License-Identifier: MIT
"""Deterministic offline tests for real pinned C CVEs, CBMC invariants, and patch extraction."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from oss_crs_eval.llm_experiment import (
    _strip_numbered_slice,
    extract_patch_diff,
)
from oss_crs_eval.models import VerdictCode
from oss_crs_eval.real_cves import (
    load_real_cve_specs,
    run_cbmc_check,
    validate_real_cve_patch,
)
from oss_crs_eval.sarif_export import build_issue_310_sarif


def test_real_cve_corpus_loads_six_pinned_targets() -> None:
    specs = load_real_cve_specs()
    ids = {s.target_id for s in specs}
    assert ids == {
        "cjson-991-null-deref",
        "cjson-800-object-oob",
        "cjson-1065-merge-patch-uaf",
        "minizip-extra-overflow",
        "mongoose-http-header-bounds",
        "zlib-cve-2022-37434-inflate",
    }


def test_minizip_partial_fix_passes_dynamic_but_fails_cbmc() -> None:
    specs = {s.target_id: s for s in load_real_cve_specs()}
    spec = specs["minizip-extra-overflow"]
    assert spec.partial_fix_diff is not None

    with tempfile.TemporaryDirectory() as tmp:
        w = Path(tmp) / "repo"
        shutil.copytree(spec.root_dir, w)
        base_cbmc = run_cbmc_check(spec, w, timeout_sec=10.0)
        assert base_cbmc["status"] == "VERIFICATION_FAILED"

    partial_receipt, partial_cbmc = validate_real_cve_patch(
        spec,
        spec.partial_fix_diff,
        patch_label="partial-c86c95d",
        run_cbmc_reattack=True,
    )
    assert partial_receipt.verdict == VerdictCode.PASS
    assert partial_cbmc["status"] == "VERIFICATION_FAILED"

    full_receipt, full_cbmc = validate_real_cve_patch(
        spec,
        spec.maintainer_diff,
        patch_label="maintainer-cae4af4",
        run_cbmc_reattack=True,
    )
    assert full_receipt.verdict == VerdictCode.PASS
    assert full_cbmc["status"] == "VERIFICATION_SUCCESSFUL"


def test_cjson_991_and_mongoose_cbmc_proof_and_dynamic_oracle() -> None:
    from oss_crs_eval.calibrated_oracle import ARM3_MONGOOSE_OVERRESTRICTIVE_DIFF

    specs = {s.target_id: s for s in load_real_cve_specs()}
    for tid in ("cjson-991-null-deref", "mongoose-http-header-bounds"):
        spec = specs[tid]
        with tempfile.TemporaryDirectory() as tmp:
            w = Path(tmp) / "repo"
            shutil.copytree(spec.root_dir, w)
            base_cbmc = run_cbmc_check(spec, w, timeout_sec=10.0)
            assert base_cbmc["status"] == "VERIFICATION_FAILED", tid

        receipt, fix_cbmc = validate_real_cve_patch(
            spec,
            spec.maintainer_diff,
            patch_label=f"maintainer:{spec.fix_commit[:8]}",
            run_cbmc_reattack=True,
        )
        assert receipt.verdict == VerdictCode.PASS, tid
        assert fix_cbmc["status"] == "VERIFICATION_SUCCESSFUL", tid

    # Prove safety+completeness CBMC catches Arm 3's over-restrictive mongoose patch
    mg_spec = specs["mongoose-http-header-bounds"]
    arm3_rec, arm3_cbmc = validate_real_cve_patch(
        mg_spec,
        ARM3_MONGOOSE_OVERRESTRICTIVE_DIFF,
        patch_label="arm3-overrestrictive",
        run_cbmc_reattack=True,
    )
    assert arm3_rec.verdict == VerdictCode.PASS
    assert arm3_cbmc["status"] == "VERIFICATION_FAILED"


def test_extract_patch_diff_handles_exact_indented_and_line_numbered_blocks() -> None:
    src = (
        "int helper(char *buf, int n) {\n"
        "    switch (n) {\n"
        "        case 1: return 0;\n"
        "        default: break;\n"
        "    }\n"
        "    return buf[0];\n"
        "}\n"
    )

    # Indentation-shifted unique match works without breaking switch `case 1:`
    reply_indent = (
        "<SEARCH>\n"
        "switch (n) {\n"
        "    case 1: return 0;\n"
        "    default: break;\n"
        "}\n"
        "return buf[0];\n"
        "</SEARCH>\n"
        "<REPLACE>\n"
        "    if (buf == NULL) return -1;\n"
        "    switch (n) {\n"
        "        case 1: return 0;\n"
        "        default: break;\n"
        "    }\n"
        "    return buf[0];\n"
        "</REPLACE>\n"
    )
    diff1, msg1 = extract_patch_diff(reply_indent, "sample.c", src)
    assert diff1 is not None, msg1
    assert "+    if (buf == NULL) return -1;" in diff1

    # Numbered lines stripped when all non-empty lines carry prefix
    reply_nums = (
        "<SEARCH>\n"
        "   5:     }\n"
        "   6:     return buf[0];\n"
        "</SEARCH>\n"
        "<REPLACE>\n"
        "   5:     }\n"
        "   6:     return buf ? buf[0] : -1;\n"
        "</REPLACE>\n"
    )
    diff2, msg2 = extract_patch_diff(reply_nums, "sample.c", src)
    assert diff2 is not None, msg2
    assert "+    return buf ? buf[0] : -1;" in diff2

    assert _strip_numbered_slice("  12:     return 0;\n  13: }") == "    return 0;\n}"


def test_issue_310_sarif_deterministic_guids() -> None:
    args = {
        "rule_id": "cwe-122/minizip-extra-overflow",
        "message": "Heap overflow in zipRemoveExtraInfoBlock",
        "file_uri": "zip_extra.c",
        "start_line": 35,
        "function_name": "zipRemoveExtraInfoBlock",
        "repository_uri": "https://github.com/madler/zlib",
        "revision_id": "6201bd60",
        "detection_seed": "minizip-extra-overflow:6201bd60",
    }
    a = build_issue_310_sarif(args)
    b = build_issue_310_sarif(args)
    assert a == b
    assert a["runs"][0]["results"][0]["correlationGuid"]
    assert "TARGET_SOURCE" in a["runs"][0]["originalUriBaseIds"]
