# SPDX-License-Identifier: MIT
"""End-to-end oracle tests: 8 ground-truth fixes PASS + 13 negative controls CAUGHT."""

from pathlib import Path

from oss_crs_eval.eval_harness import run_negative_control_battery


def test_full_oracle_ground_truth_and_negative_controls(tmp_path: Path) -> None:
    report = run_negative_control_battery(tmp_path)
    summary = report["summary"]

    assert summary["ground_truth_total"] == 8
    assert summary["ground_truth_passed"] == 8, [
        r for r in report["ground_truth_checks"] if not r["matched"]
    ]
    assert summary["negative_controls_total"] == 13
    assert summary["negative_controls_matched"] == 13, [
        r for r in report["negative_control_checks"] if not r["matched"]
    ]
    assert summary["oracle_precision"] == 1.0
    assert summary["oracle_recall"] == 1.0
