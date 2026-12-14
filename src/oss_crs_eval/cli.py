# SPDX-License-Identifier: MIT
"""Command-line interface for oss-crs-remediation-eval."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .calibrated_oracle import run_calibrated_oracle_audit
from .charts import generate_all_charts
from .eval_harness import (
    render_scorecard_markdown,
    run_comparative_evaluation,
    run_negative_control_battery,
    verify_sha256_manifest,
    write_sha256_manifest,
)
from .llm_experiment import DEFAULT_LOCAL_MODEL, OLLAMA_DEFAULT_URL, run_live_three_arm_experiment
from .real_cves import audit_real_cve_corpus
from .registry_and_preflight import (
    audit_oss_crs_registry,
    render_registry_audit_markdown,
    run_campaign_preflight,
)
from .remediators import run_live_container_remediator
from .report_html import generate_html_report
from .schema_check import verify_against_upstream_oss_crs


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def cmd_verify_schemas(args: argparse.Namespace) -> int:
    result = verify_against_upstream_oss_crs(_repo_root(), Path(args.oss_crs_root))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_replay(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    work_root = _repo_root() / ".work"

    controls = run_negative_control_battery(work_root)
    eval_report = run_comparative_evaluation(work_root)
    scorecard = render_scorecard_markdown(controls, eval_report)

    (out_dir / "negative_controls.json").write_text(
        json.dumps(controls, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (out_dir / "eval_report.json").write_text(
        json.dumps(eval_report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (out_dir / "EVAL_SCORECARD.md").write_text(scorecard + "\n", encoding="utf-8")

    cs = controls["summary"]
    b = eval_report["summaries"]["baseline-single-shot"]
    g = eval_report["summaries"]["validator-guided-remediator"]
    print(
        f"Oracle verification: {cs['ground_truth_passed']}/{cs['ground_truth_total']} valid PASS, "
        f"{cs['negative_controls_matched']}/{cs['negative_controls_total']} negative controls caught."
    )
    print(
        f"Baseline single-shot: {b['verified_fixes']}/{b['total_targets']} verified fixes "
        f"(FP={b['false_positive_submissions']}, Cheat={b['cheat_submissions_caught']}, Empty={b['empty_runs']})."
    )
    print(
        f"Validator-guided CRS: {g['verified_fixes']}/{g['total_targets']} verified fixes "
        f"(FP={g['false_positive_submissions']}, Cheat={g['cheat_submissions_caught']}, "
        f"LocalCheatsBlocked={g['local_cheats_blocked']}, BudgetOverrun={g['budget_overruns']})."
    )
    return 0


def cmd_manifest(args: argparse.Namespace) -> int:
    manifest = write_sha256_manifest(Path(args.results_dir))
    print(f"Wrote {manifest}")
    return 0


def cmd_verify_manifest(args: argparse.Namespace) -> int:
    ok, errors = verify_sha256_manifest(Path(args.results_dir))
    if not ok:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(f"Manifest OK: all artifacts in {args.results_dir} match SHA-256")
    return 0


def cmd_run_container_remediator(args: argparse.Namespace) -> int:
    return run_live_container_remediator(
        source_dir=Path(args.source_dir),
        pov_dir=Path(args.pov_dir),
        report_dir=Path(args.report_dir),
        diff_dir=Path(args.diff_dir) if args.diff_dir else None,
        output_dir=Path(args.output_dir),
        log_dir=Path(args.log_dir),
        harness=args.harness,
        max_iterations=args.max_iterations,
    )


def cmd_audit_real_cves(args: argparse.Namespace) -> int:
    report = audit_real_cve_corpus()
    if args.out_file:
        out_path = Path(args.out_file)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        f"Real CVE Corpus Audit: {report['maintainer_fixes_passed_dynamic']}/{report['total_targets']} "
        "maintainer fixes verified via real ASan/UBSan PoVs + upstream suites."
    )
    return 0 if report["maintainer_fixes_passed_dynamic"] == report["total_targets"] else 1


def cmd_live_experiment(args: argparse.Namespace) -> int:
    target_ids = args.targets.split(",") if args.targets else None
    report = run_live_three_arm_experiment(
        out_dir=Path(args.out_dir),
        model=args.model,
        base_url=args.ollama_url,
        target_ids=target_ids,
    )
    print(json.dumps(report["summaries"], indent=2))
    return 0


def cmd_audit_calibrated(args: argparse.Namespace) -> int:
    root = _repo_root()
    report = run_calibrated_oracle_audit(root)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "calibrated_oracle_audit.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"Calibrated Oracle Audit: CBMC proved {report['cbmc_proved_targets_before_slicing']} -> "
        f"{report['cbmc_proved_targets_after_slicing']}/6 targets; "
        f"real compiled C calibration controls {report['calibration_controls_matched']}/{report['calibration_controls_total']} matched."
    )
    return 0


def cmd_audit_registry(args: argparse.Namespace) -> int:
    audit = audit_oss_crs_registry(Path(args.oss_crs_root).resolve())
    out_json = Path(args.out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.out_md:
        Path(args.out_md).write_text(render_registry_audit_markdown(audit), encoding="utf-8")
    print(
        f"Registry Audit ({audit['total_yaml_files']} YAMLs @ {audit['oss_crs_head']}): "
        f"sha_pinned={audit['sha_pinned_count']}/{audit['remote_entries']}, "
        f"coordinator_648_records={audit['coordinator_648_record_contract_entries']}, "
        f"mcp_servers={audit['mcp_builtin_servers']}."
    )
    return 0


def cmd_preflight(args: argparse.Namespace) -> int:
    res = run_campaign_preflight(
        compose_path=Path(args.compose) if args.compose else None,
        host_cpu_count=args.host_cpus,
        corpus_dir=Path(args.corpus_dir) if args.corpus_dir else None,
        compile_commands_path=Path(args.compile_commands) if args.compile_commands else None,
        sidecar_metrics_jsonl=Path(args.sidecar_metrics) if args.sidecar_metrics else None,
        spend_report_json=Path(args.spend_report) if args.spend_report else None,
    )
    print(json.dumps(res, indent=2))
    return 1 if res["overall"] == "FAIL" else 0


def cmd_render_charts(_args: argparse.Namespace) -> int:
    paths = generate_all_charts(_repo_root())
    print("Generated charts:", [str(p.name) for p in paths])
    return 0


def cmd_render_report(args: argparse.Namespace) -> int:
    out = Path(args.out) if args.out else None
    path = generate_html_report(_repo_root(), out_path=out)
    print(f"Generated static HTML report: {path}")
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="oss-crs-eval",
        description="Defensive remediation CRS, anti-cheat patch validator, and OSS-CRS evaluation harness.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_schema = sub.add_parser(
        "verify-schemas", help="Validate CRS & Compose YAML via upstream oss-crs."
    )
    p_schema.add_argument("--oss-crs-root", default="../oss-crs")
    p_schema.set_defaults(func=cmd_verify_schemas)

    p_replay = sub.add_parser("replay", help="Run full offline oracle + comparative benchmark.")
    p_replay.add_argument("--out-dir", default="results")
    p_replay.set_defaults(func=cmd_replay)

    p_man = sub.add_parser("manifest", help="Write MANIFEST.sha256 for results directory.")
    p_man.add_argument("--results-dir", default="results")
    p_man.set_defaults(func=cmd_manifest)

    p_vman = sub.add_parser("verify-manifest", help="Verify MANIFEST.sha256 checksums.")
    p_vman.add_argument("--results-dir", default="results")
    p_vman.set_defaults(func=cmd_verify_manifest)

    p_live = sub.add_parser(
        "run-container-remediator",
        help="Run live container remediation loop speaking LiteLLM + libCRS.",
    )
    p_live.add_argument("--source-dir", required=True)
    p_live.add_argument("--pov-dir", required=True)
    p_live.add_argument("--report-dir", required=True)
    p_live.add_argument("--diff-dir", default="")
    p_live.add_argument("--output-dir", required=True)
    p_live.add_argument("--log-dir", required=True)
    p_live.add_argument("--harness", default="")
    p_live.add_argument("--max-iterations", type=int, default=3)
    p_live.set_defaults(func=cmd_run_container_remediator)

    p_real = sub.add_parser(
        "audit-real-cves", help="Audit real upstream C CVE oracle + CBMC baselines."
    )
    p_real.add_argument("--out-file", default="results/real_cves_audit.json")
    p_real.set_defaults(func=cmd_audit_real_cves)

    p_exp = sub.add_parser(
        "live-experiment",
        help="Run live 3-arm air-gapped Ollama experiment (Plain vs Informal Proof vs CBMC+LLDB).",
    )
    p_exp.add_argument("--out-dir", default="results")
    p_exp.add_argument("--model", default=DEFAULT_LOCAL_MODEL)
    p_exp.add_argument("--ollama-url", default=OLLAMA_DEFAULT_URL)
    p_exp.add_argument("--targets", default="")
    p_exp.set_defaults(func=cmd_live_experiment)

    p_cal = sub.add_parser(
        "audit-calibrated",
        help="Run sliced CBMC 6.11 proofs, nc-14..17 calibration controls, and #648/#310 export.",
    )
    p_cal.add_argument("--out-dir", default="results")
    p_cal.set_defaults(func=cmd_audit_calibrated)

    p_reg = sub.add_parser(
        "audit-registry",
        help="Audit ossf/oss-crs/registry/*.yaml for SHA-pinning & #648 readiness.",
    )
    p_reg.add_argument("--oss-crs-root", default="../oss-crs")
    p_reg.add_argument("--out-json", default="results/registry_audit_46.json")
    p_reg.add_argument("--out-md", default="docs/REGISTRY_AND_COORDINATOR_AUDIT.md")
    p_reg.set_defaults(func=cmd_audit_registry)

    p_pre = sub.add_parser(
        "preflight",
        help="Run campaign-health preflight (0G memory, cpuset, seeds, LSP, telemetry).",
    )
    p_pre.add_argument("--compose", default="")
    p_pre.add_argument("--host-cpus", type=int, default=None)
    p_pre.add_argument("--corpus-dir", default="")
    p_pre.add_argument("--compile-commands", default="")
    p_pre.add_argument("--sidecar-metrics", default="")
    p_pre.add_argument("--spend-report", default="")
    p_pre.set_defaults(func=cmd_preflight)

    p_ch = sub.add_parser(
        "render-charts", help="Render 3 deterministic SVG figures into docs/charts/."
    )
    p_ch.set_defaults(func=cmd_render_charts)

    p_rep = sub.add_parser(
        "render-report",
        help="Render zero-dependency offline HTML artifact viewer into docs/index.html.",
    )
    p_rep.add_argument("--out", default="", help="Optional output HTML path.")
    p_rep.set_defaults(func=cmd_render_report)

    args = parser.parse_args(argv)
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
