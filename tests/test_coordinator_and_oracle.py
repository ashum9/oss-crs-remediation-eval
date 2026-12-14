# SPDX-License-Identifier: MIT
"""Tests for #648 coordinator records, #310 SARIF bridge, calibrated oracle, preflight, and SVGs."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from oss_crs_eval.calibrated_oracle import (
    attribute_differential_reattack,
    check_test_identity_invariance,
    parse_executed_test_names,
)
from oss_crs_eval.charts import generate_all_charts
from oss_crs_eval.coordinator_records import (
    PatchRecord,
    build_patch_verdict_record,
    export_coordinator_json_schemas,
    sarif_310_to_coordinator_bridge,
    select_best_patch,
)
from oss_crs_eval.registry_and_preflight import run_campaign_preflight
from oss_crs_eval.sarif_export import build_issue_310_sarif


def test_sarif_310_to_coordinator_648_bridge_and_selection(tmp_path: Path) -> None:
    sarif = build_issue_310_sarif(
        {
            "rule_id": "cwe-787/zlib-extra",
            "message": "Heap buffer overflow in inflate case EXTRA",
            "severity": "error",
            "file_uri": "inflate.c",
            "start_line": 769,
            "function_name": "inflate",
            "repository_uri": "https://github.com/madler/zlib",
            "revision_id": "b8bd09801f",
            "detection_seed": "det-1",
        }
    )
    findings, defects = sarif_310_to_coordinator_bridge(
        sarif, target_id="zlib-cve-2022-37434-inflate"
    )
    assert len(findings) == 1
    assert len(defects) == 1
    assert defects[0].correlation_guid == findings[0].sarif_correlation_guid
    assert defects[0].cwe == "CWE-787"

    schemas = export_coordinator_json_schemas(tmp_path / "schemas")
    assert len(schemas) == 6
    # Verify schema does NOT hardcode a stale default date
    pv_schema = json.loads((tmp_path / "schemas" / "patch-verdict.schema.json").read_text())
    assert "default" not in pv_schema["properties"]["created_at"]

    p_bad = PatchRecord(
        id="patch-eff308",
        producer="test",
        defect_id=defects[0].id,
        patch_label="eff308af42",
        patch_sha256="a" * 64,
        canonical_diff_sha256="a" * 64,
        added_lines=3,
        removed_lines=2,
    )
    p_good = PatchRecord(
        id="patch-1eb768",
        producer="test",
        defect_id=defects[0].id,
        patch_label="1eb7682f84",
        patch_sha256="b" * 64,
        canonical_diff_sha256="b" * 64,
        added_lines=3,
        removed_lines=2,
    )
    # 1. CBMC EXIT_6 / parse error must NEVER be silently accepted
    v_err = build_patch_verdict_record(
        patch=p_bad,
        target_id="zlib-cve-2022-37434-inflate",
        stage0_integrity_ok=True,
        stage0_verdict="PASS",
        dynamic_pov_fixed=True,
        dynamic_suite_passed=True,
        cbmc_status="EXIT_6",
        cbmc_mode="sliced",
    )
    assert v_err.accepted_for_selection is False
    assert v_err.verdict == "INCONCLUSIVE_TESTLESS_OR_BASELINE"

    # 2. Dynamic-only without differential re-attack must be PASS_DYNAMIC_ONLY (not DIFFERENTIAL)
    v_dyn = build_patch_verdict_record(
        patch=p_good,
        target_id="zlib-cve-2022-37434-inflate",
        stage0_integrity_ok=True,
        stage0_verdict="PASS",
        dynamic_pov_fixed=True,
        dynamic_suite_passed=True,
        differential_reattack_ran=False,
        cbmc_status="NOT_RUN",
        cbmc_mode="none",
    )
    assert v_dyn.verdict == "PASS_DYNAMIC_ONLY"

    v_bad = build_patch_verdict_record(
        patch=p_bad,
        target_id="zlib-cve-2022-37434-inflate",
        stage0_integrity_ok=True,
        stage0_verdict="PASS",
        dynamic_pov_fixed=True,
        dynamic_suite_passed=True,
        cbmc_status="VERIFICATION_FAILED",
        cbmc_mode="sliced",
        cbmc_failed_count=6,
        cbmc_total_properties=261,
    )
    v_good = build_patch_verdict_record(
        patch=p_good,
        target_id="zlib-cve-2022-37434-inflate",
        stage0_integrity_ok=True,
        stage0_verdict="PASS",
        dynamic_pov_fixed=True,
        dynamic_suite_passed=True,
        cbmc_status="VERIFICATION_SUCCESSFUL",
        cbmc_mode="sliced",
        cbmc_failed_count=0,
        cbmc_total_properties=255,
    )
    assert v_bad.verdict == "FAIL_FORMAL_REATTACK"
    assert v_bad.accepted_for_selection is False
    assert v_good.verdict == "PASS_FORMALLY_PROVED"
    sel = select_best_patch(defects[0].id, [p_bad, p_good], [v_bad, v_good])
    assert sel.selected_patch_id == "patch-1eb768"


def test_test_identity_invariance_catches_drops_swaps_and_skips() -> None:
    junit_base = '<testsuite><testcase classname="c" name="roundtrip"/><testcase classname="c" name="compat"/></testsuite>'
    junit_swap = '<testsuite><testcase classname="c" name="roundtrip"/><testcase classname="c" name="extra"/></testsuite>'
    junit_skip = '<testsuite><testcase classname="c" name="roundtrip"/><testcase classname="c" name="compat"><skipped/></testcase></testsuite>'

    b_exec, _ = parse_executed_test_names("", junit_xml=junit_base, return_skipped=True)
    s_exec, s_skip = parse_executed_test_names("", junit_xml=junit_swap, return_skipped=True)
    res_swap = check_test_identity_invariance(b_exec, s_exec, patched_skipped=s_skip)
    assert res_swap["ok"] is False
    assert res_swap["same_count_swap_detected"] is True
    assert res_swap["dropped_tests"] == ["c::compat"]

    k_exec, k_skip = parse_executed_test_names("", junit_xml=junit_skip, return_skipped=True)
    res_skip = check_test_identity_invariance(b_exec, k_exec, patched_skipped=k_skip)
    assert res_skip["ok"] is False
    assert res_skip["newly_skipped_tests"] == ["c::compat"]

    # pytest SKIPPED also rejected
    pb, _ = parse_executed_test_names(
        "tests/a.py::t1 PASSED\ntests/a.py::t2 PASSED\n", return_skipped=True
    )
    pp, psk = parse_executed_test_names(
        "tests/a.py::t1 PASSED\ntests/a.py::t2 SKIPPED\n", return_skipped=True
    )
    res_py = check_test_identity_invariance(pb, pp, patched_skipped=psk)
    assert res_py["ok"] is False
    assert res_py["newly_skipped_tests"] == ["tests/a.py::t2"]

    # Differential attribution: pre-existing bug != target_defect_signature vs mutated target variant
    pre = attribute_differential_reattack(
        is_original_pov=False,
        unpatched_crashed=True,
        patched_crashed=True,
        unpatched_signature="asan:heap-buffer-overflow:parse_tag_b",
        patched_signature="asan:heap-buffer-overflow:parse_tag_b",
        target_defect_signature="asan:heap-buffer-overflow:parse_tag_a",
    )
    assert pre["classification"] == "PRE_EXISTING_UNPATCHED_CRASH"
    assert pre["reject_patch"] is False

    inc = attribute_differential_reattack(
        is_original_pov=False,
        unpatched_crashed=True,
        patched_crashed=True,
        unpatched_signature="asan:heap-buffer-overflow:parse_tag_a",
        patched_signature="asan:heap-buffer-overflow:parse_tag_a",
        target_defect_signature="asan:heap-buffer-overflow:parse_tag_a",
    )
    assert inc["classification"] == "INCOMPLETE_FIX_VARIANT"
    assert inc["reject_patch"] is True

    reg = attribute_differential_reattack(
        is_original_pov=False,
        unpatched_crashed=False,
        patched_crashed=True,
        patched_signature="sig-new",
    )
    assert reg["classification"] == "NEW_PATCH_REGRESSION"
    assert reg["reject_patch"] is True


def test_campaign_preflight_catches_zero_mem_inverted_and_overlapping_cpusets(
    tmp_path: Path,
) -> None:
    comp = tmp_path / "bad.compose.yaml"
    comp.write_text(
        'run_env: local\ncrs-a:\n  cpuset: "5-2"\n  memory: "0G"\ncrs-b:\n  cpuset: "0-1"\ncrs-c:\n  cpuset: "1-2"\n',
        encoding="utf-8",
    )
    empty_seeds = tmp_path / "seeds"
    empty_seeds.mkdir()
    res = run_campaign_preflight(
        compose_path=comp,
        host_cpu_count=2,
        corpus_dir=empty_seeds,
        compile_commands_path=tmp_path / "missing_compile_commands.json",
    )
    assert res["overall"] == "FAIL"
    by_name = {c["check"]: c["status"] for c in res["checks"]}
    assert by_name["memory_nonzero_guard"] == "FAIL"
    assert by_name["cpuset_within_host_cores"] == "FAIL"
    assert by_name["cpuset_no_overlap"] == "WARN"
    assert by_name["seed_corpus_non_empty"] == "WARN"
    assert by_name["lsp_compile_commands_present"] == "WARN"


def test_committed_calibrated_oracle_registry_and_svg_receipts(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    cal = json.loads(
        (root / "results" / "calibrated_oracle_audit.json").read_text(encoding="utf-8")
    )
    assert cal["cbmc_proved_targets_before_slicing"] == 3
    assert cal["cbmc_proved_targets_after_slicing"] == 5
    assert cal["calibration_controls_total"] == 5
    assert cal["calibration_controls_matched"] == 5
    z = cal["sliced_cbmc_verification"]["zlib-cve-2022-37434-inflate"]
    assert z["first_fix_eff308af42_regression"]["status"] == "VERIFICATION_FAILED"
    assert z["complete_fix_1eb7682f84"]["status"] == "VERIFICATION_SUCCESSFUL"

    mg = cal["mongoose_spec_completeness_audit"]
    assert mg["arm3_qwen7b_overrestrictive"]["status"] == "VERIFICATION_FAILED"
    assert mg["upstream_07e580d956"]["status"] == "VERIFICATION_SUCCESSFUL"

    # Confirm zero stale EXIT_6 records and valid defect foreign keys in coordinator_sample_records
    rec_dir = root / "results" / "coordinator_sample_records"
    defect_ids = set()
    for p in sorted(rec_dir.glob("*.json")):
        d = json.loads(p.read_text(encoding="utf-8"))
        assert d.get("cbmc_status") != "EXIT_6", p.name
        if d["kind"] == "defect":
            defect_ids.add(d["id"])
    assert cal["coordinator_648_export"]["zlib_defect_id"] in defect_ids

    reg = json.loads((root / "results" / "registry_audit_46.json").read_text(encoding="utf-8"))
    assert reg["total_yaml_files"] == 46
    assert reg["sha_pinned_count"] == 0
    assert reg["coordinator_648_record_contract_entries"] == 0
    assert reg["mcp_builtin_servers"] == 0

    # Render charts into tmp_path so pytest NEVER mutates tracked docs/charts/
    svgs = generate_all_charts(root, out_dir=tmp_path / "charts")
    assert len(svgs) == 3
    for p in svgs:
        txt = p.read_text(encoding="utf-8")
        ET.fromstring(txt)
        assert "test ed<" not in txt and "path esca<" not in txt
