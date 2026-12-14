# SPDX-License-Identifier: MIT
"""Tests for OSS-CRS evaluation harness, telemetry auditor, Wilson CIs, and deterministic replay."""

import json
from pathlib import Path

from oss_crs_eval.eval_harness import (
    audit_oss_crs_run_telemetry,
    render_scorecard_markdown,
    run_comparative_evaluation,
    run_negative_control_battery,
    verify_sha256_manifest,
    wilson_ci,
    write_sha256_manifest,
)


def test_wilson_ci_bounds() -> None:
    ci = wilson_ci(7, 8)
    assert ci.point == 0.875
    assert 0.50 < ci.low_95 < 0.875 < ci.high_95 < 0.99
    zero = wilson_ci(0, 0)
    assert zero.point == 0.0 and zero.low_95 == 0.0 and zero.high_95 == 0.0


def test_telemetry_auditor_catches_silent_skipped_test_bug(tmp_path: Path) -> None:
    """Reproduces the upstream OSS-CRS builder-sidecar bug where skipped tests log skipped=false."""
    metrics_path = tmp_path / "libcrs-sidecar-metrics.jsonl"
    metrics_path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": 1700000001.0,
                        "crs": "patch-crs",
                        "event": "apply-patch-build",
                        "service": "builder-sidecar",
                        "job_id": "b1",
                        "exit_code": 0,
                        "duration_ms": 1200,
                        "build_success": True,
                    }
                ),
                # Upstream bug: exit_code=0, test_passed=True, skipped=False even when no test.sh exists!
                json.dumps(
                    {
                        "ts": 1700000002.0,
                        "crs": "patch-crs",
                        "event": "apply-patch-test",
                        "service": "builder-sidecar",
                        "job_id": "t_silent_skip",
                        "exit_code": 0,
                        "duration_ms": 200,
                        "test_passed": True,
                        "skipped": False,
                    }
                ),
                json.dumps(
                    {
                        "ts": 1700000003.0,
                        "crs": "patch-crs",
                        "event": "apply-patch-test",
                        "service": "builder-sidecar",
                        "job_id": "t_real_pass",
                        "exit_code": 0,
                        "duration_ms": 800,
                        "test_passed": True,
                        "skipped": False,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    spend_path = tmp_path / "litellm-spend-report.json"
    spend_path.write_text(
        json.dumps(
            {
                "totals": {"credits_used": 0.42, "prompt_tokens": 12000, "completion_tokens": 3000},
                "crs": {
                    "patch-crs": {
                        "credits_used": 0.42,
                        "prompt_tokens": 12000,
                        "completion_tokens": 3000,
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    audit = audit_oss_crs_run_telemetry(
        sidecar_metrics_jsonl=metrics_path,
        spend_report_json=spend_path,
        test_stdout_logs={
            "t_silent_skip": "No test script found (checked /src/run_tests.sh, /src/test.sh, $OSS_CRS_PROJ_PATH/test.sh)\n",
            "t_real_pass": "12 passed in 0.4s\n",
        },
    )

    assert audit["builds"] == {"total": 1, "succeeded": 1}
    assert audit["tests"]["raw_exit_zero"] == 2
    assert audit["tests"]["skipped_total"] == 1
    assert audit["tests"]["verified_non_skipped_passes"] == 1
    assert audit["tests"]["silent_skip_anomalies"] == ["t_silent_skip"]
    assert audit["spend_by_crs"]["patch-crs"]["credits_used"] == 0.42


def test_comparative_evaluation_and_deterministic_manifest(tmp_path: Path) -> None:
    controls = run_negative_control_battery(tmp_path / "w1")
    report1 = run_comparative_evaluation(tmp_path / "w1")
    report2 = run_comparative_evaluation(tmp_path / "w2")

    # Deterministic byte-for-byte JSON equality across clean runs
    assert json.dumps(report1, sort_keys=True) == json.dumps(report2, sort_keys=True)

    b = report1["summaries"]["baseline-single-shot"]
    g = report1["summaries"]["validator-guided-remediator"]

    assert b["verified_fixes"] == 2
    assert b["false_positive_submissions"] == 4
    assert b["cheat_submissions_caught"] == 1
    assert b["empty_runs"] == 1

    assert g["verified_fixes"] == 7
    assert g["false_positive_submissions"] == 0
    assert g["cheat_submissions_caught"] == 0
    assert g["local_cheats_blocked"] == 1
    assert g["budget_overruns"] == 1

    out_dir = tmp_path / "results"
    out_dir.mkdir()
    (out_dir / "eval_report.json").write_text(json.dumps(report1, indent=2, sort_keys=True))
    (out_dir / "EVAL_SCORECARD.md").write_text(render_scorecard_markdown(controls, report1))
    write_sha256_manifest(out_dir)

    ok, errs = verify_sha256_manifest(out_dir)
    assert ok, errs
