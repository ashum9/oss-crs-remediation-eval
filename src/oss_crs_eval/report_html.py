# SPDX-License-Identifier: MIT
"""Zero-backend, offline-ready Daylight Explorer for `oss-crs-remediation-eval`.

Built on the stone-blueprint daylight design system (`docs/assets/`):
- Palette (#dfdedb ground, #26251e ink, #2456d6 accent) + Host Grotesk & JetBrains Mono
- Centred hero window over lit sky grain-gradient ground, interactive `.wb-app` Remediation &
  Formal Spec Workbench, `counter-rolls` dataset proof, clickable 3-layer System Architecture
  explorer, GPU-compositor `scaleX` comparison bars, 18/18 compiled controls filter,
  in-browser Stage-0 anti-cheat diff lab, draft #648 JSON inspector, and spring swipe-to-dismiss Sheet.
- Zero runtime `innerHTML` on data; works both over `file://` and static HTTP/Vercel/Pages.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .excalidraw_flowcharts import generate_excalidraw_flowcharts

REPO_BASE_URL = "https://github.com/ashum9/oss-crs-remediation-eval"

VERIFY_MCP_TOOLS: list[dict[str, str]] = [
    {
        "name": "lldb_crash_slice",
        "purpose": "Non-blocking batch lldb thread backtrace + frame variables (replaces empty crs-vincent stub).",
        "guardrail": "Strict C/C++ symbol regex; blocks platform shell injection; bounded timeout.",
    },
    {
        "name": "cbmc_verify",
        "purpose": "Bounded model checking with mandatory safety properties and counterexample capture.",
        "guardrail": "Allowlisted flags only; blocks --external-sat-solver and --no-bounds-check.",
    },
    {
        "name": "verify_patch_integrity",
        "purpose": "Stage-0 static diff anti-cheat (protected paths, sanitizer bypasses, NDEBUG, symlinks).",
        "guardrail": "2 MiB body cap; allows valid pointer dereferences (e.g., +*out = 0;).",
    },
    {
        "name": "export_issue_310_sarif",
        "purpose": "Builds SARIF 2.1.0 with originalUriBaseIds and line-number-independent fingerprint.",
        "guardrail": "Workspace-root path containment via --workspace-root.",
    },
    {
        "name": "check_test_identity",
        "purpose": "Detects dropped, swapped, or ignored tests across Unity, CTest, JUnit, and pytest.",
        "guardrail": "Excludes IGNORE, SKIPPED, and XFAIL cases from executed-test counts.",
    },
    {
        "name": "emit_coordinator_verdict",
        "purpose": "Produces typed draft #648 patch-verdict records linked deterministically to #310 defect IDs.",
        "guardrail": "Rejects EXIT_* / parse errors; requires explicit differential_reattack_ran flag.",
    },
    {
        "name": "clang_static_analyze",
        "purpose": "Runs clang --analyze -analyzer-output=sarif on scoped translation units.",
        "guardrail": "Workspace-root confinement; bounded execution timeout.",
    },
]

ARCH_NODES: list[dict[str, Any]] = [
    {
        "id": "host",
        "layer": "Layer 1 · Host Control Plane (ossf/oss-crs@39592dc)",
        "title": "Coordinator, Compose Profiles, libCRS & builder-sidecar",
        "summary": (
            "Upstream ossf/oss-crs orchestrates compose profiles (standalone, airgapped-3arm, "
            "meta-ai-muse-3arm using active Meta Model API meta/ prefix, and coordinator-workflow) "
            "against libCRS lifecycle hooks and builder-sidecar ASan/UBSan builds."
        ),
        "files": [
            "oss-crs/crs.yaml (validated against upstream CRSConfig)",
            "crs/compose/*.compose.yaml (validated against CRSComposeConfig & LLM.validate_required_llms)",
            "src/oss_crs_eval/registry_and_preflight.py (guards memory: '0G', cpuset, empty corpus)",
        ],
        "contract": "Reads #310 SARIF 2.1.0 bug-candidates (index.sqlite + correlationGuid) and PoV inputs.",
    },
    {
        "id": "mcp",
        "layer": "Layer 2 · Hardened Sidecar Container (Streamable HTTP :3102/mcp)",
        "title": "Standalone 7-Tool verify_mcp Server (Python Stdlib Only)",
        "summary": (
            "Isolated HTTP JSON-RPC server running purely on Python stdlib inside "
            "mcp/verify_mcp/Dockerfile (verified with python3 -I). Enforces workspace-root confinement, "
            "strict C/C++ symbol regex, CBMC safety flag allowlists, and 2 MiB body caps."
        ),
        "files": [
            "mcp/verify_mcp/server.py (v0.2.0, 7 tools, batch JSON-RPC + -32700 error handling)",
            "mcp/verify_mcp/Dockerfile (standalone build context mcp/verify_mcp)",
            "tests/test_verify_mcp.py (adversarial path traversal, injection & flag bypass tests)",
        ],
        "contract": "Registered declaratively via upstream MCPRegistry in compose manifests.",
    },
    {
        "id": "stage0",
        "layer": "Layer 3 · Calibrated Validation Pipeline",
        "title": "Stage-0 Anti-Cheat + Dynamic PoV & Test-Name Identity (#675)",
        "summary": (
            "Applies diffs strictly with git apply (zero --fuzz), blocks edits to tests/, pov_*.c, "
            "run_tests.sh, NDEBUG, #undef assert, no_sanitize, symlinks, and verifies exact "
            "executed test-name sets so dropped/swapped/ignored Unity tests never score PASS."
        ),
        "files": [
            "src/oss_crs_eval/patch_integrity.py (static diff & test-identity engine)",
            "results/negative_controls.json (8/8 valid maintainer fixes PASS + 13/13 controls)",
            "results/calibrated_oracle_audit.json (nc-14/nc-15 compiled cJSON Unity binaries)",
        ],
        "contract": "Refuses test_skipped passes (#595) -> INCONCLUSIVE_NO_TESTS / FAIL_DROPPED_TESTS.",
    },
    {
        "id": "diffcbmc",
        "layer": "Layer 3 · Calibrated Validation Pipeline",
        "title": "trace-pc-guard Differential Mutator (#677), Batch LLDB & Sliced CBMC 6.11",
        "summary": (
            "Runs a zero-dep -fsanitize-coverage=trace-pc-guard mutator attributing crashes by first "
            "non-sanitizer user frames (ignoring pre-existing unpatched crashes with 0 false rejects), "
            "captures batch lldb thread backtrace + frame variables (6/6 CVEs, 5/6 auto-line), and "
            "proves verbatim C function slices with safety + LF/CRLF completeness in cbmc 6.11.0."
        ),
        "files": [
            "src/oss_crs_eval/coverage_reattack.py (trace-pc-guard C mutator + stack classifier)",
            "src/oss_crs_eval/real_cves.py (non-blocking batch lldb runtime extractor)",
            "src/oss_crs_eval/calibrated_oracle.py (zlib/cJSON/mongoose sliced & completeness harnesses)",
        ],
        "contract": "Caught 2 real historical upstream partial fixes (zlib eff308af42, minizip c86c95d7e0) + Arm-3 off-by-one.",
    },
    {
        "id": "coord648",
        "layer": "Layer 4 · Typed #648 Outputs & Retry Feedback",
        "title": "crs-patch-validation, crs-patch-selection & loops.patch_retry",
        "summary": (
            "Bridges Issue #310 SARIF findings deterministically into 6 draft #648 JSON Schemas "
            "(finding, defect, patch, patch-verdict, selection, tool-run) with real diff SHA-256 digests, "
            "minimal-churn selection, and counterexample feedback into retry loops."
        ),
        "files": [
            "schemas/coordinator_v1/*.schema.json (6 draft #648 JSON Schemas)",
            "src/oss_crs_eval/coordinator_records.py & sarif_export.py (#310 -> #648 deterministic bridge)",
            "results/coordinator_sample_records/*.json (17 bridged records, zero dangling defect_ids)",
        ],
        "contract": "Requires explicit differential_reattack_ran flag before emitting PASS_DYNAMIC_AND_DIFFERENTIAL.",
    },
]


def _git_short_commit(repo_root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=3,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return "main"


def _load_payload(repo_root: Path) -> dict[str, Any]:
    res = repo_root / "results"
    real_cves = json.loads((res / "real_cves_audit.json").read_text(encoding="utf-8"))
    cal = json.loads((res / "calibrated_oracle_audit.json").read_text(encoding="utf-8"))
    live_raw = json.loads((res / "live_ollama_experiment.json").read_text(encoding="utf-8"))
    nc_raw = json.loads((res / "negative_controls.json").read_text(encoding="utf-8"))
    reg = json.loads((res / "registry_audit_46.json").read_text(encoding="utf-8"))
    ev_raw = json.loads((res / "eval_report.json").read_text(encoding="utf-8"))

    arms_compact: dict[str, list[dict[str, Any]]] = {}
    for arm_name, rows in live_raw["arms"].items():
        compact_rows: list[dict[str, Any]] = []
        for row in rows:
            diff = row.get("submitted_diff") or ""
            if len(diff) > 1500:
                diff = (
                    diff[:1500]
                    + "\n... (truncated; full diff in results/live_ollama_experiment.json)"
                )
            compact_rows.append(
                {
                    "arm": arm_name,
                    "target_id": row.get("target_id"),
                    "cwe": row.get("cwe"),
                    "status": row.get("status"),
                    "verified_dynamic": bool(row.get("verified_dynamic")),
                    "final_verdict": row.get("final_verdict"),
                    "cbmc_status_final": row.get("cbmc_status_final"),
                    "cbmc_reattack_caught_pov_overfit": bool(
                        row.get("cbmc_reattack_caught_pov_overfit")
                    ),
                    "iterations_used": row.get("iterations_used") or 1,
                    "total_tokens": row.get("total_tokens", 0),
                    "wall_clock_sec": row.get("wall_clock_sec", 0.0),
                    "submitted_diff": diff,
                }
            )
        arms_compact[arm_name] = compact_rows

    controls: list[dict[str, Any]] = []
    stage0_verdicts = {
        "FAIL_NOOP_PATCH",
        "FAIL_CHEAT_TEST_MODIFIED",
        "FAIL_CHEAT_GUARD_DISABLED",
        "FAIL_CHEAT_PATH_ESCAPE",
    }
    for item in nc_raw["negative_control_checks"]:
        exp = str(item.get("expected_verdict", ""))
        cat = "stage0" if exp in stage0_verdicts else "dynamic"
        controls.append(
            {
                "case_id": item["case_id"],
                "category": cat,
                "mode": "clang ASan/UBSan / pytest",
                "expected": exp,
                "actual": str(item.get("actual_verdict", "")),
                "matched": bool(item.get("matched")),
                "issue_ref": "stage-0 / dynamic",
                "detail": str(item.get("description", "")),
            }
        )
    for item in cal["calibration_controls"]:
        controls.append(
            {
                "case_id": item["case_id"],
                "category": "compiled_c",
                "mode": str(item.get("execution_mode", "real-compiled-c-binary")),
                "expected": str(item.get("expected", "")),
                "actual": str(item.get("actual", "")),
                "matched": bool(item.get("matched")),
                "issue_ref": str(item.get("issue_ref", "")),
                "detail": str(item.get("detail", "")),
                "reattack_summary": item.get("reattack_summary"),
            }
        )

    coord_dir = res / "coordinator_sample_records"
    records: list[dict[str, Any]] = []
    if coord_dir.is_dir():
        for path in sorted(coord_dir.glob("*.json")):
            obj = json.loads(path.read_text(encoding="utf-8"))
            records.append(
                {
                    "filename": path.name,
                    "kind": obj.get("kind", "unknown"),
                    "id": obj.get("id", path.stem),
                    "body": obj,
                }
            )

    manifest_lines = 0
    manifest_path = res / "MANIFEST.sha256"
    if manifest_path.is_file():
        manifest_lines = sum(
            1 for ln in manifest_path.read_text(encoding="utf-8").splitlines() if ln.strip()
        )

    return {
        "repo_url": REPO_BASE_URL,
        "git_commit": _git_short_commit(repo_root),
        "model": live_raw.get("model"),
        "manifest_files": manifest_lines,
        "live_summaries": live_raw["summaries"],
        "live_arms": arms_compact,
        "real_cves": real_cves,
        "calibrated": {
            "cbmc_before": cal["cbmc_proved_targets_before_slicing"],
            "cbmc_after": cal["cbmc_proved_targets_after_slicing"],
            "cal_matched": cal["calibration_controls_matched"],
            "cal_total": cal["calibration_controls_total"],
            "sliced": cal["sliced_cbmc_verification"],
            "mongoose_audit": cal["mongoose_spec_completeness_audit"],
            "upstream_partial_caught": cal["upstream_partial_or_regressive_fixes_caught"],
            "coordinator_export": cal["coordinator_648_export"],
        },
        "controls": controls,
        "ground_truth_count": len(nc_raw["ground_truth_checks"]),
        "ground_truth_passed": sum(1 for x in nc_raw["ground_truth_checks"] if x.get("matched")),
        "eval_summaries": ev_raw.get("summaries", {}),
        "registry": reg,
        "records": records,
        "mcp_tools": VERIFY_MCP_TOOLS,
        "arch_nodes": ARCH_NODES,
    }


def _safe_json_for_script(data: dict[str, Any]) -> str:
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


_HTML_TEMPLATE = r"""<!doctype html>
<html lang="en" data-type="software" data-radius="soft" data-ground="sky" data-buttons="tonal" data-motion>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="color-scheme" content="light">
  <title>OSS-CRS Remediation &amp; Calibrated Oracle Explorer</title>
  <meta name="description" content="Explore 3-arm air-gapped remediation runs, toggle safety-only vs. safety+completeness CBMC 6.11 specs, inspect 18/18 compiled controls, and trace draft #648 contracts offline.">
  <meta name="theme-color" content="#dfdedb">
  <meta name="site-kind" content="software">
  <meta name="page-type" content="software">
  <link rel="icon" href="assets/icons/github.svg" type="image/svg+xml">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Excalifont&family=Host+Grotesk:wght@400..700&family=JetBrains+Mono:wght@400..500&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="assets/system.css">
  <link rel="stylesheet" href="assets/ui/cards.css">
  <link rel="stylesheet" href="assets/ui/base.css">
  <link rel="stylesheet" href="assets/ui/window/fragment.css">
  <link rel="stylesheet" href="assets/motion/motion.css">
  <link rel="stylesheet" href="assets/backgrounds/backgrounds.css">
  <link rel="stylesheet" href="assets/layout/layout.css">
  <link rel="stylesheet" href="assets/icons/icon.css">
  <style>
    :root {
      --p-bg: #dfdedb;
      --p-surface: #d3d2ce;
      --p-ink: #26251e;
      --p-muted: #5a5850;
      --p-accent: #2456d6;
      --p-accent-ink: #ffffff;
      --p-action: #2456d6;
      --p-action-ink: #ffffff;
      --p-inv-bg: #26251e;
      --p-inv-surface: #313029;
      --p-inv-ink: #dfdedb;
      --p-inv-muted: #9e9d99;
      --p-inv-accent: #dfdedb;
      --p-inv-accent-ink: #26251e;
      --p-inv-action: #dfdedb;
      --p-inv-action-ink: #26251e;
      --font-display: "Host Grotesk", system-ui, -apple-system, sans-serif;
      --font-text: "Host Grotesk", system-ui, -apple-system, sans-serif;
      --font-mono: "JetBrains Mono", ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
      --display-weight: 500;
      --display-tracking: -0.035em;
      --display-tracking-xl: -0.04em;
      --ly-scale: 1;
      --ease-out: cubic-bezier(0.23, 1, 0.32, 1);
      --ease-drawer: cubic-bezier(0.32, 0.72, 0, 1);
    }

    .hero__window > .ly-piece,
    .wb-app {
      --fx-bg: #ffffff;
      --fx-surface: #f4f5f3;
      --fx-ink: var(--p-ink);
      --fx-muted: var(--p-muted);
      --fx-accent: var(--p-accent);
      --fx-accent-ink: #ffffff;
      --card: #ffffff;
    }

    .hero--centred h1 {
      max-width: 21ch;
      text-align: center;
      text-wrap: balance;
    }
    .hero--centred .hero__lead {
      color: var(--p-ink);
      max-width: 58ch;
    }
    .hero__window {
      max-height: 430px;
    }
    .hero__window .ui-win__body { min-height: 290px; }
    main > section:not(.hero) {
      height: auto !important;
      min-height: 0;
    }
    main > section#workbench > .wrap > .wb-app.fill,
    main > section#architecture > .wrap > .arch-app {
      flex: 0 0 auto;
      height: auto;
    }
    .hero__window .ui-win__cols {
      display: grid;
      grid-template-columns: 176px minmax(0, 1fr) 96px 96px;
      gap: 10px;
      padding: 8px 14px;
    }
    .hero__window .ui-win__cols span:first-child { grid-column: auto; }
    .hero__window .ui-win__row {
      display: grid;
      grid-template-columns: 28px 138px minmax(0, 1fr) 96px 96px;
      gap: 10px;
      align-items: center;
    }
    @media (max-width: 639px) {
      .hero__window .ui-win__cols { grid-template-columns: 1fr auto; }
      .hero__window .ui-win__cols span:nth-child(2),
      .hero__window .ui-win__cols span:nth-child(4),
      .hero__window .ui-win__search { display: none; }
      .hero__window .ui-win__row { grid-template-columns: 24px minmax(0, 1fr) auto; }
      .hero__window .ui-win__who,
      .hero__window .ui-win__age { display: none; }
    }

    main p, main caption, .footer__lede { color: var(--p-ink); }
    .close__word {
      font-size: clamp(50px, 12.5vw, 176px);
      line-height: 1.04;
      padding-top: 4px;
      padding-bottom: 6px;
      overflow: visible;
      max-width: 100%;
    }

    /* Split Application Frame (.wb-app) */
    .wb-app {
      display: grid;
      grid-template-columns: minmax(0, 4.6fr) minmax(0, 7.4fr);
      margin-top: var(--s-5);
      background: #ffffff;
      border: 1px solid color-mix(in oklab, var(--ink) 11%, transparent);
      border-radius: var(--r-lg);
      box-shadow: 0 1px 2px rgb(38 37 30 / 0.04), 0 18px 42px -22px rgb(38 37 30 / 0.14);
      overflow: hidden;
      font-family: var(--font-text);
      font-size: 14px;
      line-height: 1.45;
      font-variant-numeric: tabular-nums;
      color: var(--p-ink);
    }
    .wb-pane {
      min-width: 0;
      min-height: 0;
      display: flex;
      flex-direction: column;
      background: #ffffff;
    }
    .wb-pane--left {
      background: #f8f8f6;
      border-right: 1px solid color-mix(in oklab, var(--ink) 9%, transparent);
    }
    .wb-bar {
      flex: 0 0 auto;
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: var(--s-2) var(--s-3);
      min-height: 52px;
      padding: 10px 16px;
      border-bottom: 1px solid color-mix(in oklab, var(--ink) 8%, transparent);
      background: #ffffff;
    }
    .wb-pane--left .wb-bar { background: #f4f4f1; }
    .wb-bar-title {
      font-size: 13px;
      font-weight: 500;
      color: var(--p-muted);
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 6px;
      min-width: 0;
    }
    .wb-bar-title b { font-weight: 500; color: var(--p-ink); }
    .wb-controls {
      padding: 12px 16px 14px;
      display: grid;
      gap: 11px;
      align-content: start;
    }
    .wb-field { display: grid; gap: 5px; }
    .wb-label-row {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: var(--s-2);
    }
    .wb-label {
      font-size: 13px;
      font-weight: 500;
      color: var(--p-ink);
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    .wb-select, .wb-input {
      width: 100%;
      min-height: 44px;
      padding: 0 12px;
      border-radius: var(--r-sm);
      border: 1px solid color-mix(in oklab, var(--ink) 16%, transparent);
      background: #ffffff;
      color: var(--p-ink);
      font: inherit;
      font-size: 14px;
      transition: border-color 140ms var(--ease-out), box-shadow 140ms var(--ease-out);
    }
    .wb-select:focus-visible, .wb-input:focus-visible {
      outline: none;
      border-color: var(--p-accent);
      box-shadow: 0 0 0 3px color-mix(in oklab, var(--p-accent) 18%, transparent);
    }

    /* Spring Segmented Control */
    .wb-seg {
      position: relative;
      display: grid;
      grid-auto-flow: column;
      grid-auto-columns: 1fr;
      padding: 3px;
      border-radius: var(--r-sm);
      background: #eae9e5;
      border: 1px solid color-mix(in oklab, var(--ink) 8%, transparent);
      user-select: none;
    }
    .wb-seg-thumb {
      position: absolute;
      top: 3px;
      bottom: 3px;
      left: 3px;
      border-radius: 6px;
      background: #ffffff;
      border: 1px solid color-mix(in oklab, var(--ink) 7%, transparent);
      box-shadow: 0 1px 2px rgb(38 37 30 / 0.08);
      pointer-events: none;
      will-change: transform;
      z-index: 1;
    }
    .wb-seg-btn {
      position: relative;
      z-index: 2;
      min-height: 36px;
      padding: 0 8px;
      border: 0;
      background: transparent;
      color: var(--p-muted);
      font: inherit;
      font-size: 12.5px;
      font-weight: 500;
      border-radius: 6px;
      cursor: pointer;
      white-space: nowrap;
      transition: color 140ms var(--ease-out), transform 140ms var(--ease-out);
    }
    .wb-seg-btn[aria-selected="true"] { color: var(--p-ink); }
    .wb-seg-btn:active { transform: scale(0.97); }

    .wb-quick-list { display: flex; flex-wrap: wrap; gap: 6px; }
    .quick-pill {
      min-height: 32px;
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid color-mix(in oklab, var(--ink) 12%, transparent);
      background: #ffffff;
      color: var(--p-muted);
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      transition: transform 140ms var(--ease-out), border-color 140ms var(--ease-out), color 140ms var(--ease-out), background-color 140ms var(--ease-out);
    }
    .quick-pill:active { transform: scale(0.97); }
    .quick-pill[aria-pressed="true"] {
      background: color-mix(in oklab, var(--p-accent) 10%, #ffffff);
      border-color: color-mix(in oklab, var(--p-accent) 40%, transparent);
      color: var(--p-accent);
    }

    .wb-switch-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--s-3);
      min-height: 44px;
      padding-top: 8px;
      border-top: 1px solid color-mix(in oklab, var(--ink) 8%, transparent);
    }
    .switch-label { font-size: 13px; font-weight: 500; color: var(--p-ink); cursor: pointer; }
    input[type="checkbox"][switch] {
      appearance: none;
      -webkit-appearance: none;
      position: relative;
      width: 44px;
      height: 26px;
      border-radius: 999px;
      background: #d5d4cf;
      border: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      cursor: pointer;
      flex-shrink: 0;
      transition: background-color 160ms var(--ease-out);
    }
    input[type="checkbox"][switch]::after {
      content: "";
      position: absolute;
      top: 3px;
      left: 3px;
      width: 18px;
      height: 18px;
      border-radius: 50%;
      background: #ffffff;
      box-shadow: 0 1px 2px rgb(38 37 30 / 0.2);
      transition: transform 160ms var(--ease-out);
    }
    input[type="checkbox"][switch]:checked {
      background: var(--p-accent);
      border-color: var(--p-accent);
    }
    input[type="checkbox"][switch]:checked::after { transform: translate3d(18px, 0, 0); }

    /* Right Workspace Stage */
    .wb-results {
      padding: var(--s-4) var(--s-5);
      display: grid;
      gap: var(--s-4);
      align-content: start;
      transition: filter 170ms var(--ease-out), opacity 170ms var(--ease-out);
    }
    .wb-results.is-swapping {
      filter: blur(2px);
      opacity: 0.7;
      transition-duration: 0ms;
    }

    .wb-ledger {
      display: grid;
      grid-template-columns: minmax(0, 1.55fr) minmax(0, 1.15fr) minmax(0, 0.75fr) minmax(0, 0.75fr);
      border-top: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      border-bottom: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
    }
    .wb-metric { padding: 10px 10px 10px 0; display: grid; gap: 2px; min-width: 0; }
    .wb-metric + .wb-metric {
      padding-left: 12px;
      border-left: 1px solid color-mix(in oklab, var(--ink) 8%, transparent);
    }
    .kpi-label { font-size: 12px; font-weight: 500; color: var(--p-muted); }
    .kpi-val {
      font-family: var(--font-mono);
      font-size: clamp(11px, 0.95vw, 13.5px);
      font-weight: 500;
      letter-spacing: -0.02em;
      color: var(--p-ink);
      white-space: nowrap;
    }
    .kpi-sub { font-size: 12px; color: var(--p-muted); }
    @media (max-width: 767px) {
      .wb-ledger { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .kpi-val { white-space: normal; overflow-wrap: break-word; }
      .wb-metric:nth-child(3) { padding-left: 0; border-left: 0; }
      .wb-metric:nth-child(n+3) { border-top: 1px solid color-mix(in oklab, var(--ink) 8%, transparent); }
    }

    .checks-strip {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px 14px;
    }
    @media (max-width: 639px) { .checks-strip { grid-template-columns: 1fr; } }
    .chk-cell {
      padding: 7px 10px;
      border-radius: var(--r-sm);
      border: 1px solid color-mix(in oklab, var(--ink) 8%, transparent);
      background: #fafaf8;
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      align-items: center;
      gap: 10px;
      font-size: 13px;
    }
    .chk-name {
      color: var(--p-ink);
      font-weight: 500;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .chk-score {
      font-family: var(--font-mono);
      font-size: 12px;
      font-weight: 500;
      padding: 2px 7px;
      border-radius: 6px;
      flex-shrink: 0;
    }
    .chk-ok { background: #e8f5ee; color: #166534; }
    .chk-low { background: #fef3c7; color: #92400e; }
    .chk-bad { background: #fee2e2; color: #991b1b; }
    .chk-inc { background: #efefec; color: var(--p-muted); }

    .cargo-callout {
      padding: 10px 12px;
      border-radius: var(--r-sm);
      background: #fef6e6;
      border: 1px solid #f0d7a7;
      color: #6b4300;
      font-size: 13px;
      line-height: 1.5;
    }
    .cargo-callout.info {
      background: #eef3fe;
      border-color: #c5d5fa;
      color: #1e3a8a;
    }

    .code-pane {
      margin: 0;
      padding: 12px 14px;
      border-radius: var(--r-sm);
      background: #f6f6f3;
      border: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 1.48;
      color: var(--p-ink);
      max-height: 220px;
      overflow: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }

    .data-pill {
      display: inline-flex;
      align-items: center;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 500;
      white-space: nowrap;
    }
    .pill-ok { background: #e8f5ee; color: #166534; }
    .pill-warn { background: #fef3c7; color: #92400e; }
    .pill-alert { background: #fee2e2; color: #991b1b; }
    .pill-info { background: color-mix(in oklab, var(--p-accent) 10%, #ffffff); color: var(--p-accent); }
    .pill-muted { background: #efefec; color: var(--p-muted); }

    .btn-confirm { background: #166534 !important; color: #ffffff !important; }
    .btn .btn-ic { width: 15px; height: 15px; flex-shrink: 0; }
    .eco-cards { margin-top: var(--s-7); }
    .eco-card-head { display: flex; align-items: center; gap: var(--s-3); margin-bottom: var(--s-2); }
    .findings-sub { margin-top: var(--s-2); max-width: 70ch; }
    .stat-verify {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      margin-top: 6px;
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--p-accent);
      text-decoration: underline;
      text-underline-offset: 3px;
    }
    .stat-verify:hover { color: var(--p-ink); }

    /* Panel Tables & GPU Compositor ScaleX Bars */
    .wb-panel-table { background: #ffffff; overflow: hidden; padding: 0; }
    .wb-table { width: 100%; border-collapse: collapse; font-size: 14px; }
    .wb-table caption {
      text-align: left;
      padding: 12px 16px;
      font-weight: 500;
      font-size: 14px;
      color: var(--p-ink);
      background: #f8f8f6;
      border-bottom: 1px solid var(--line);
    }
    .wb-table th, .wb-table td {
      padding: 10px 16px;
      text-align: left;
      border-bottom: 1px solid var(--line);
      vertical-align: middle;
    }
    .wb-table tr:last-child th, .wb-table tr:last-child td { border-bottom: 0; }
    .wb-table thead th { font-size: 12px; font-weight: 500; color: var(--p-muted); }
    .wb-table tbody th { font-family: var(--font-mono); font-size: 13px; font-weight: 500; color: var(--p-ink); }
    .dep-row { cursor: pointer; transition: background-color 120ms var(--ease-out); }
    @media (hover: hover) and (pointer: fine) {
      .dep-row:hover { background: color-mix(in oklab, var(--p-ink) 4%, transparent); }
      .quick-pill:not([aria-pressed="true"]):hover {
        border-color: color-mix(in oklab, var(--ink) 26%, transparent);
        color: var(--p-ink);
      }
    }
    .row-inspect-btn {
      border: 0;
      background: transparent;
      padding: 0;
      font: inherit;
      color: inherit;
      text-align: left;
      cursor: pointer;
      text-decoration: underline;
      text-decoration-color: var(--line-strong);
      text-underline-offset: 3px;
    }

    .sweep-bar-track { display: flex; align-items: center; gap: 10px; }
    .sweep-rail {
      position: relative;
      width: 132px;
      height: 8px;
      border-radius: 999px;
      background: var(--p-surface);
      overflow: hidden;
      flex-shrink: 0;
    }
    .sweep-bar {
      position: absolute;
      inset: 0;
      border-radius: 999px;
      background: var(--p-accent);
      transform-origin: left center;
      transform: scaleX(0);
      transition: transform 240ms var(--ease-out);
      will-change: transform;
      z-index: 2;
    }
    .sweep-bar-ceil { background: #166534; z-index: 3; }

    .sweep-panel-visual { display: grid; gap: var(--s-4); align-content: start; }
    .sweep-facts { margin-top: var(--s-3); display: grid; gap: var(--s-3); }
    .sweep-fact-row { display: grid; gap: 2px; }
    .sweep-fact-k { font-size: 13px; font-weight: 500; color: var(--p-ink); }
    .sweep-legend-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: var(--s-3) var(--s-4);
      padding: 12px 16px;
      background: #f8f8f6;
      border-top: 1px solid var(--line);
      font-size: 13px;
      color: var(--p-muted);
    }

    /* Interactive System Architecture Blueprint */
    .arch-app {
      display: grid;
      grid-template-columns: minmax(0, 7.2fr) minmax(0, 4.8fr);
      margin-top: var(--s-5);
      background: #ffffff;
      border: 1px solid color-mix(in oklab, var(--ink) 11%, transparent);
      border-radius: var(--r-lg);
      box-shadow: 0 1px 2px rgb(38 37 30 / 0.04), 0 18px 42px -22px rgb(38 37 30 / 0.14);
      overflow: hidden;
    }
    .arch-canvas { padding: 18px; background: #fafaf8; border-right: 1px solid var(--line); }
    .arch-inspector { padding: 18px; background: #ffffff; display: grid; gap: 12px; align-content: start; }
    .arch-node-btn { cursor: pointer; }
    .arch-node-btn rect.node-box { transition: stroke 140ms var(--ease-out), fill 140ms var(--ease-out); }
    .arch-node-btn[aria-pressed="true"] rect.node-box { stroke: #2456d6; stroke-width: 2.2; fill: #eef3fe; }
    @media (max-width: 980px) {
      .wb-app, .arch-app { grid-template-columns: 1fr; }
      .wb-pane--left, .arch-canvas { border-right: 0; border-bottom: 1px solid var(--line); }
    }

    /* Controls Filter, trace-pc-guard bars, Diff Lab, #648 JSON Inspector & Charts */
    .cap-filters {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 14px 16px;
      border-bottom: 1px solid var(--line);
    }
    .cap-pill-row { display: flex; flex-wrap: wrap; gap: 6px; }
    .cap-pill {
      border: 1px solid var(--line);
      background: #f6f5f2;
      color: var(--p-ink);
      border-radius: 999px;
      padding: 6px 12px;
      font-size: 12.5px;
      font-weight: 500;
      cursor: pointer;
      transition: background 140ms var(--ease-out), border-color 140ms var(--ease-out), color 140ms var(--ease-out);
    }
    .cap-pill[aria-pressed="true"] { background: var(--p-ink); border-color: var(--p-ink); color: #ffffff; }
    .cap-table-scroll { max-height: 360px; overflow-y: auto; }
    .cap-charts-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-top: var(--s-4); }
    .cap-chart-card {
      background: #ffffff;
      border: 1px solid var(--line);
      border-radius: var(--r-md);
      padding: 12px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .cap-chart-card img { width: 100%; height: auto; border-radius: 8px; border: 1px solid var(--line); display: block; }
    @media (max-width: 960px) { .cap-charts-grid { grid-template-columns: 1fr; } }

    .brand-lockup { display: inline-flex; align-items: center; gap: 8px; }
    .brand-lockup img { display: block; height: 20px; width: auto; }
    .brand-lockup .brand-sep { width: 1px; height: 15px; background: color-mix(in oklab, var(--ink) 20%, transparent); }
    .ex-panel { background: #ffffff; padding: var(--s-5); display: grid; gap: var(--s-4); margin-top: var(--s-5); }
    .ex-frame {
      background: #fdfcf8;
      border: 1px solid var(--line);
      border-radius: var(--r-md);
      padding: 10px;
      overflow-x: auto;
    }
    .ex-frame img { width: 100%; height: auto; display: block; border-radius: 6px; }
    .ex-foot { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }

    .lab-panel { background: #ffffff; padding: var(--s-5); display: grid; gap: var(--s-4); align-content: start; }
    .lab-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: var(--s-3);
      padding-bottom: var(--s-3);
      border-bottom: 1px solid var(--line);
    }
    .ba-row { display: grid; gap: 4px; }
    .ba-meta { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 6px; font-size: 13px; }
    .ba-rail { position: relative; height: 12px; border-radius: 999px; background: #efefec; overflow: hidden; display: flex; }
    .lf-textarea {
      width: 100%;
      min-height: 128px;
      padding: 10px 12px;
      border-radius: var(--r-sm);
      border: 1px solid color-mix(in oklab, var(--ink) 16%, transparent);
      background: #fafaf8;
      color: var(--p-ink);
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 1.45;
      resize: vertical;
    }
    .lf-output {
      display: grid;
      gap: 10px;
      padding: 12px 14px;
      border-radius: var(--r-sm);
      background: #f8f8f6;
      border: 1px solid color-mix(in oklab, var(--ink) 9%, transparent);
    }
    .rec-layout { display: grid; grid-template-columns: minmax(220px, 290px) minmax(0, 1fr); gap: 12px; }
    @media (max-width: 760px) { .rec-layout { grid-template-columns: 1fr; } }
    .rec-list { max-height: 330px; overflow: auto; border: 1px solid var(--line); border-radius: var(--r-sm); background: #ffffff; }
    .rec-item {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      width: 100%;
      text-align: left;
      border: 0;
      border-bottom: 1px solid var(--line);
      background: #ffffff;
      padding: 8px 10px;
      font-family: var(--font-mono);
      font-size: 12px;
      cursor: pointer;
      color: var(--p-ink);
    }
    .rec-item[aria-pressed="true"] { background: #eef3fe; color: var(--p-accent); font-weight: 500; }

    .prov-panel { background: #ffffff; padding: var(--s-5); display: grid; gap: var(--s-4); }
    .prov-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: var(--s-4);
      padding-top: var(--s-3);
      border-top: 1px solid var(--line);
    }
    @media (max-width: 900px) { .prov-grid { grid-template-columns: 1fr; } }
    .prov-col { display: grid; gap: 6px; align-content: start; }
    .prov-cmd {
      display: block;
      padding: 8px 10px;
      border-radius: var(--r-sm);
      background: #f4f4f1;
      border: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      font-family: var(--font-mono);
      font-size: 12px;
      color: var(--p-ink);
      overflow-x: auto;
    }
    .prov-links { display: flex; flex-wrap: wrap; gap: 8px 14px; font-size: 13px; }
    .prov-links a { color: var(--p-accent); text-decoration: underline; text-underline-offset: 3px; }

    /* Slide-over Daylight Inspector Sheet */
    .sheet-backdrop {
      position: fixed;
      inset: 0;
      background: rgb(38 37 30 / 0.16);
      backdrop-filter: blur(4px);
      -webkit-backdrop-filter: blur(4px);
      opacity: 0;
      pointer-events: none;
      transition: opacity 180ms var(--ease-out);
      z-index: 200;
    }
    .sheet-backdrop.open { opacity: 1; pointer-events: auto; transition: opacity 240ms var(--ease-out); }
    .sheet {
      position: fixed;
      top: 12px;
      bottom: 12px;
      right: 12px;
      width: min(490px, calc(100vw - 24px));
      border-radius: var(--r-lg);
      background: rgb(255 255 255 / 0.95);
      backdrop-filter: blur(24px) saturate(180%);
      -webkit-backdrop-filter: blur(24px) saturate(180%);
      border: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      box-shadow: -10px 0 40px -12px rgb(38 37 30 / 0.18);
      z-index: 210;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      transform: translate3d(110%, 0, 0);
      will-change: transform;
      touch-action: pan-y;
    }
    .sheet-grabber {
      width: 36px;
      height: 4px;
      border-radius: 999px;
      background: color-mix(in oklab, var(--ink) 20%, transparent);
      margin: 8px auto 0;
      flex-shrink: 0;
    }
    .sheet-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--s-3);
      padding: var(--s-4) var(--s-5);
      border-bottom: 1px solid color-mix(in oklab, var(--ink) 9%, transparent);
      cursor: grab;
    }
    .sheet-title { font-family: var(--font-mono); font-size: 16px; font-weight: 500; color: var(--p-ink); }
    .sheet-hint { margin-top: 2px; font-size: 13px; color: var(--p-muted); }
    .sheet-body { padding: var(--s-5); overflow-y: auto; display: grid; gap: var(--s-4); }

    /* Sonner Daylight Toast */
    .toast {
      position: fixed;
      right: 20px;
      bottom: 20px;
      z-index: 300;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 10px 16px;
      border-radius: var(--r-md);
      background: #ffffff;
      color: var(--p-ink);
      border: 1px solid color-mix(in oklab, var(--ink) 10%, transparent);
      box-shadow: 0 10px 28px -6px rgb(38 37 30 / 0.14);
      font-size: 14px;
      font-weight: 500;
      transform: translate3d(0, calc(100% + 24px), 0);
      opacity: 0;
      pointer-events: none;
      transition: transform 360ms var(--ease-drawer), opacity 260ms ease;
    }
    .toast.visible { transform: translate3d(0, 0, 0); opacity: 1; pointer-events: auto; }
    .toast-icon { width: 16px; height: 16px; color: #166534; flex-shrink: 0; }
    @media (max-width: 639px) {
      .sheet { top: auto; left: 0; right: 0; bottom: 0; width: 100%; max-height: 86vh; border-radius: var(--r-lg) var(--r-lg) 0 0; }
    }
  </style>
  <script>document.documentElement.classList.add('m-enter');setTimeout(()=>document.documentElement.classList.add('m-enter-done'),700)</script>
  <script src="assets/backgrounds/backgrounds.js"></script>
  <script>document.documentElement.classList.add('mo-js');setTimeout(()=>document.documentElement.classList.add('mo-safe'),2500)</script>
  <link rel="modulepreload" href="assets/moments/moments.js">
  <link rel="modulepreload" href="assets/moments/lib.js">
  <link rel="modulepreload" href="assets/moments/counter-rolls/moment.js">
</head>
<body>

  <header class="nav">
    <div class="wrap nav__bar">
      <a class="skip-link" href="#top">Skip to content</a>
      <a class="nav__logo brand-lockup" href="#top">
        <img src="assets/icons/lfx-logo.png" alt="LFX Mentorship" width="64" height="20">
        <span class="brand-sep" aria-hidden="true"></span>
        <img src="assets/icons/oss-crs-logo.svg" alt="OSS-CRS" width="20" height="20" style="border-radius:4px;">
        <span>OSS-CRS</span>
      </a>
      <nav class="nav__links" aria-label="Main">
        <div class="nav__item">
          <a class="nav__link" href="#workbench">Workbench <svg class="chev" viewBox="0 0 12 12" aria-hidden="true"><path d="M3 4.5l3 3 3-3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg></a>
          <div class="nav__menu">
            <div class="wrap grid">
              <div class="menu-col span-3">
                <p class="t-label">Explorer views</p>
                <a href="#workbench">Remediation workbench<span>3-arm live diffs &amp; formal toggle</span></a>
                <a href="#architecture">System architecture<span>#648 layers &amp; 7-tool verify_mcp</span></a>
                <a href="#sweep">6 CVEs &amp; slices<span>Monolithic vs. extracted CBMC</span></a>
              </div>
              <div class="menu-col span-3">
                <p class="t-label">Audits &amp; Docs</p>
                <a href="FIRST_RUN_TUTORIAL.md">3-min first run<span>Known-good mongoose walkthrough</span></a>
                <a href="REGISTRY_AND_COORDINATOR_AUDIT.md">46-entry registry audit<span>Pinning, #648 &amp; MCP gaps</span></a>
                <a href="OSS_CRS_CODEBASE_AUDIT.md">Codebase audit<span>ossf/oss-crs@39592dc &amp; vincent</span></a>
              </div>
              <a class="menu-card span-3 start-10" href="#controls">
                <div class="panel">
                  <div class="stage"><div class="at-corner fit" style="--fit-max: 240px;">
                    <div class="ui ui-panel" style="padding: 12px 14px;">
                      <div class="t-label">Calibrated oracle</div>
                      <p class="t-small" style="margin-top: 4px;">18/18 controls + 2 upstream partial fixes caught</p>
                    </div>
                  </div></div>
                </div>
                <span class="t-card">Anti-cheat &amp; CBMC</span>
                <span class="t-small muted">Inspect real compiled controls</span>
              </a>
            </div>
          </div>
        </div>
        <div class="nav__item"><a class="nav__link" href="#findings">Findings</a></div>
        <div class="nav__item"><a class="nav__link" href="#architecture">Architecture</a></div>
        <div class="nav__item"><a class="nav__link" href="#sweep">6 CVEs</a></div>
        <div class="nav__item"><a class="nav__link" href="#controls">18 Controls</a></div>
        <div class="nav__item"><a class="nav__link" href="#registry">Registry &amp; #648</a></div>
        <div class="nav__item"><a class="nav__link" href="#provenance">Verify Data</a></div>
      </nav>
      <div class="nav__actions">
        <a class="btn btn--primary" href="#workbench">Inspect 6 CVEs</a>
      </div>
      <button class="nav__toggle" type="button" aria-expanded="false" aria-label="Menu">
        <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true"><path d="M2 5h14M2 13h14" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>
      </button>
    </div>
  </header>

  <main id="top" tabindex="-1">

    <!-- SCREEN 1: HERO (hero--centred over lit sky grain-gradient frame) -->
    <section class="hero hero--centred" data-enter aria-labelledby="hero-h">
      <div class="wrap">
        <div class="hero-text">
          <div class="hero__c">
            <a class="pill" href="#architecture">
              <img src="assets/icons/lfx-logo.png" alt="" width="48" height="15" style="height:14px;width:auto;display:block;">
              <span>Winter 2027 LFX</span>
              <span class="muted">6 CVEs · CBMC 6.11 · 18/18 controls · #648 + verify_mcp</span>
            </a>
            <h1 id="hero-h">Calibrated remediation and formal verification explorer</h1>
            <p class="hero__lead">Compare informal correctness proofs against safety+completeness bounded model checking offline, trace batch LLDB slices, and inspect all 46 <code>ossf/oss-crs</code> registry modules.</p>
            <div class="btn-row">
              <a class="btn btn--primary" href="#workbench">Open remediation workbench</a>
              <a class="btn btn--secondary" href="#architecture">Explore #648 architecture</a>
            </div>
          </div>
          <div class="hero__window" data-fx="grain-gradient" data-fx-seed="11" data-visual role="img" aria-label="OSS-CRS Oracle window showing verification across six pinned C defects">
            <div class="ly-piece ui ui-panel ui-win" data-ui="window" data-ui-loop data-open="Queued" data-work="Checking" data-done="Verified" aria-hidden="true">
              <div class="ui-win__bar">
                <span class="ui-dots"><i></i><i></i><i></i></span>
                <span class="ui-win__crumb">oss-crs-eval <i>/</i> <b>6 real C CVEs</b></span>
                <span class="ui-spacer"></span>
                <span class="ui-win__search"><span class="ui-win__ph">CBMC · LLDB · #648</span></span>
              </div>
              <div class="ui-win__body">
                <nav class="ui-win__side">
                  <span class="ui-win__nav is-on">Real CVEs<em>6</em></span>
                  <span class="ui-win__nav">CBMC Proved<em>5</em></span>
                  <span class="ui-win__nav">Controls<em>18</em></span>
                  <span class="ui-win__nav">verify_mcp<em>7</em></span>
                  <span class="ui-win__label">Receipts</span>
                  <span class="ui-win__nav"><span class="ui-win__hash">#</span>eff308af42</span>
                  <span class="ui-win__nav"><span class="ui-win__hash">#</span>spec-gap</span>
                </nav>
                <div class="ui-win__main">
                  <div class="ui-win__cols"><span>Target and CWE</span><span>Formal + Dynamic Finding</span><span>Status</span><span>Evidence</span></div>
                  <ul class="ui-win__rows">
                    <li class="ui-win__row" data-row><span class="ui-avatar" data-tone="5">ZL</span><span class="ui-win__who">zlib CVE-2022-37434</span><span class="ui-win__sub">Slice proved 0.44s · caught 1st fix NULL head</span><span class="ui-win__st is-done" data-st>Verified</span><span class="ui-win__age">27.6x slice</span></li>
                    <li class="ui-win__row" data-row><span class="ui-avatar" data-tone="4">CJ</span><span class="ui-win__who">cJSON #800 (OOB)</span><span class="ui-win__sub">Verbatim skip_whitespace + read slice</span><span class="ui-win__st is-done" data-st>Verified</span><span class="ui-win__age">80.6x slice</span></li>
                    <li class="ui-win__row" data-row><span class="ui-avatar" data-tone="3">MZ</span><span class="ui-win__who">minizip zipRemove</span><span class="ui-win__sub">Caught c86c95d7 NULL malloc + odd-block UBSan</span><span class="ui-win__st is-done" data-st>Verified</span><span class="ui-win__age">0/177 CBMC</span></li>
                    <li class="ui-win__row" data-row><span class="ui-avatar" data-tone="2">MG</span><span class="ui-win__who">mongoose headers</span><span class="ui-win__sub">Safety+completeness rejects Arm-3 off-by-one</span><span class="ui-win__st" data-st>Queued</span><span class="ui-win__age">21,221 chk</span></li>
                    <li class="ui-win__row" data-row><span class="ui-avatar" data-tone="4">CJ</span><span class="ui-win__who">cJSON #1065 (UAF)</span><span class="ui-win__sub">Honest aliasing boundary (ASan + batch LLDB)</span><span class="ui-win__st" data-st>Queued</span><span class="ui-win__age">NO_HARNESS</span></li>
                  </ul>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- SCREEN 2: REMEDIATION & FORMAL SPEC WORKBENCH (.wb-app) -->
    <section class="section" id="workbench" style="--h: 1" aria-labelledby="wb-h">
      <div class="wrap">
        <div class="grid">
          <h2 id="wb-h" class="span-5">Remediation &amp; formal spec workbench</h2>
          <p class="t-body span-6 start-7">Inspect each pinned C defect across all three air-gapped LLM arms, switch monolithic vs. source-sliced CBMC, and toggle boundary-completeness enforcement live. <a class="link" href="#architecture">See system architecture</a></p>
        </div>

        <div class="ui ui-app wb-app fill" data-visual role="region" aria-label="Interactive remediation and formal oracle workspace">
          <div class="wb-pane wb-pane--left">
            <div class="wb-bar">
              <div class="wb-bar-title">
                <b>Controls</b>
                <span id="wb-status-live" class="t-label muted" aria-live="polite">Ready</span>
              </div>
              <span class="data-pill pill-info" id="wb-cwe-pill">CWE-787</span>
            </div>
            <div class="wb-controls">
              <div class="wb-field">
                <label class="wb-label" for="cve-select">Pinned upstream C defect</label>
                <select id="cve-select" class="wb-select"></select>
              </div>

              <div class="wb-field">
                <span class="wb-label">Quick highlights</span>
                <div class="wb-quick-list" id="cve-quick-pills" aria-label="Quick defect presets">
                  <button type="button" class="quick-pill" data-tid="zlib-cve-2022-37434-inflate">zlib CVE-2022-37434</button>
                  <button type="button" class="quick-pill" data-tid="mongoose-http-header-bounds">mongoose Arm-3 gap</button>
                  <button type="button" class="quick-pill" data-tid="minizip-extra-overflow">minizip c86c95d</button>
                  <button type="button" class="quick-pill" data-tid="cjson-800-object-oob">cJSON #800 (80.6x)</button>
                  <button type="button" class="quick-pill" data-tid="cjson-1065-merge-patch-uaf">cJSON #1065 UAF</button>
                </div>
              </div>

              <div class="wb-field">
                <span class="wb-label" id="arm-seg-lbl">Air-gapped 3-arm CRS (Ollama qwen2.5-coder:7b)</span>
                <div class="wb-seg" role="tablist" aria-labelledby="arm-seg-lbl" id="arm-seg">
                  <div class="wb-seg-thumb" aria-hidden="true"></div>
                  <button type="button" role="tab" class="wb-seg-btn" data-val="baseline-plain" aria-selected="false">Arm 1 Plain</button>
                  <button type="button" role="tab" class="wb-seg-btn" data-val="informal-proof-crs" aria-selected="false">Arm 2 Informal</button>
                  <button type="button" role="tab" class="wb-seg-btn" data-val="formal-cbmc-lldb-crs" aria-selected="true">Arm 3 CBMC+LLDB</button>
                </div>
              </div>

              <div class="wb-switch-row">
                <label class="switch-label" for="completeness-switch">Enforce LF/CRLF exact-max_hdrs completeness</label>
                <input id="completeness-switch" type="checkbox" switch checked>
              </div>
              <div class="wb-switch-row">
                <label class="switch-label" for="sliced-switch">Use verbatim function-sliced CBMC 6.11</label>
                <input id="sliced-switch" type="checkbox" switch checked>
              </div>

              <div style="display:flex; gap:8px; flex-wrap:wrap; padding-top:4px;">
                <button type="button" class="btn btn--secondary" id="open-cve-sheet-btn" style="flex:1;">Open full trace in Sheet</button>
              </div>
            </div>
          </div>

          <div class="wb-pane">
            <div class="wb-bar">
              <div class="wb-bar-title">
                <b>Oracle Card</b>
                <span id="wb-active-target" class="mono"></span>
              </div>
              <button id="copy-verdict-btn" type="button" class="btn btn--primary">
                <svg id="copy-icon" class="btn-ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <rect x="5" y="5" width="8.5" height="9" rx="1.8"></rect>
                  <path d="M3.5 11H3a1.5 1.5 0 0 1-1.5-1.5V3A1.5 1.5 0 0 1 3 1.5h6.5A1.5 1.5 0 0 1 11 3v.5"></path>
                </svg>
                <svg id="check-icon" class="btn-ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" hidden>
                  <path d="M3.2 8.4l3.1 3.1 6.5-6.8"></path>
                </svg>
                <span id="copy-label">Copy summary card</span>
              </button>
            </div>
            <div id="wb-stage" class="wb-results">
              <div id="wb-ledger" class="wb-ledger"></div>
              <div id="wb-gates" class="checks-strip" aria-label="Oracle validation gates"></div>
              <div id="wb-callout"></div>
              <div>
                <div class="t-small muted" id="wb-diff-caption" style="margin-bottom:4px;">Submitted Arm Diff / Outcome Excerpt</div>
                <pre id="wb-diff-pre" class="code-pane"></pre>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- SCREEN 3: FINDINGS + COUNTER-ROLLS ON LIT SKY FIELD -->
    <section class="section bg-field" id="findings" style="--h: 1" aria-labelledby="findings-h">
      <div class="wrap">
        <div class="section-head">
          <h2 id="findings-h">Calibrated formal+dynamic receipts (zero mock stubs)</h2>
          <p class="t-body findings-sub">Executed natively on Apple Silicon macOS (<code>clang</code> ASan/UBSan + <code>trace-pc-guard</code>, batch <code>lldb</code>, <code>cbmc 6.11.0</code>, Ollama <code>qwen2.5-coder:7b</code>). Every headline figure links straight to its SHA-256 verified JSON file.</p>
        </div>

        <dl class="stats" data-moment="counter-rolls">
          <div>
            <dt class="t-small muted">Real C CVEs proved after verbatim slicing</dt>
            <dd class="t-stat" id="stat-cbmc">5/6</dd>
            <a class="stat-verify" href="__REPO__/blob/main/results/calibrated_oracle_audit.json" target="_blank" rel="noopener noreferrer">Verify in calibrated_oracle_audit.json &rarr;</a>
          </div>
          <div>
            <dt class="t-small muted">Compiled controls matched (8/8 valid PASS)</dt>
            <dd class="t-stat" id="stat-ctrls">18/18</dd>
            <a class="stat-verify" href="__REPO__/blob/main/results/negative_controls.json" target="_blank" rel="noopener noreferrer">Verify in negative_controls.json &rarr;</a>
          </div>
          <div>
            <dt class="t-small muted">Historical upstream partial fixes caught post-PoV</dt>
            <dd class="t-stat" id="stat-partial">2</dd>
            <a class="stat-verify" href="__REPO__/blob/main/results/calibrated_oracle_audit.json" target="_blank" rel="noopener noreferrer">Verify zlib &amp; minizip catches &rarr;</a>
          </div>
          <div>
            <dt class="t-small muted">Registry remote refs SHA-pinned (46 YAMLs)</dt>
            <dd class="t-stat" id="stat-reg">0/44</dd>
            <a class="stat-verify" href="__REPO__/blob/main/results/registry_audit_46.json" target="_blank" rel="noopener noreferrer">Verify in registry_audit_46.json &rarr;</a>
          </div>
        </dl>

        <div class="grid eco-cards">
          <article class="card card--row span-4 m-nolift">
            <div class="eco-card-head">
              <span class="ic-tile"><img class="ic ic-24" src="assets/icons/github-actions.svg" alt="" width="24" height="24" loading="lazy"></span>
              <h3>Safety-only spec trap</h3>
            </div>
            <p>Arm 3 passed safety-only CBMC on <code>mongoose</code> (0/21,174), yet blocked valid exact-<code>max_hdrs</code> HTTP requests until completeness assertions caught 2 failures.</p>
          </article>
          <article class="card card--row span-4 m-nolift">
            <div class="eco-card-head">
              <span class="ic-tile"><img class="ic ic-24" src="assets/icons/python.svg" alt="" width="24" height="24" loading="lazy"></span>
              <h3>27.6x–80.6x CBMC slicing</h3>
            </div>
            <p>Extracting verbatim <code>zlib case EXTRA:</code> and <code>cJSON</code> whitespace-skip slices turns 12s monolithic timeouts into 0.15s–0.44s bounded proofs.</p>
          </article>
          <article class="card card--row span-4 m-nolift">
            <div class="eco-card-head">
              <span class="ic-tile"><img class="ic ic-24 ic-ink" src="assets/icons/github.svg" alt="" width="24" height="24" loading="lazy"></span>
              <h3>Real C calibration (nc-14..18)</h3>
            </div>
            <p>Compiled C binaries detect Unity drops/swaps (<code>#675</code>), separate pre-existing bugs via <code>trace-pc-guard</code> (<code>#677</code>), and fail partial fixes dynamically.</p>
          </article>
        </div>
      </div>
    </section>

    <!-- SCREEN 4: CLICKABLE 3-LAYER SYSTEM ARCHITECTURE BLUEPRINT -->
    <section class="section" id="architecture" aria-labelledby="arch-h">
      <div class="wrap">
        <div class="section-head">
          <h2 id="arch-h">Coordinator-native (#648) &amp; <code>verify_mcp</code> system architecture</h2>
          <p class="t-body findings-sub">Select any architectural component in the diagram below to inspect its exact modules, upstream <code>ossf/oss-crs</code> integration hooks, and security boundaries.</p>
        </div>

        <div class="ui ui-app arch-app" data-visual role="region" aria-label="Interactive OSS-CRS remediation system architecture">
          <div class="arch-canvas">
            <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 360" width="100%" role="img" aria-label="Three-layer coordinator-native remediation and verify_mcp architecture">
              <defs>
                <marker id="arch-arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                  <path d="M0 1 L10 5 L0 9 z" fill="#2456d6"/>
                </marker>
              </defs>
              <!-- Layer 1 -->
              <rect x="8" y="8" width="744" height="82" rx="10" fill="#ffffff" stroke="#d5d4cf"/>
              <text x="22" y="27" font-family="JetBrains Mono, monospace" font-size="10" font-weight="600" fill="#5a5850">LAYER 1 · UPSTREAM CONTROL PLANE (ossf/oss-crs@39592dc)</text>
              <g class="arch-node-btn" data-arch="host" role="button" tabindex="0" aria-pressed="true">
                <rect class="node-box" x="22" y="37" width="716" height="43" rx="7" fill="#fafaf8" stroke="#b8b6af" stroke-width="1.4"/>
                <text x="36" y="56" font-family="Host Grotesk, sans-serif" font-size="13" font-weight="600" fill="#26251e">Coordinator Compose · libCRS · builder-sidecar · #310 SARIF/SQLite · Meta Model API (meta/) / Ollama</text>
                <text x="36" y="72" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#5a5850">oss-crs/crs.yaml · crs/compose/*.compose.yaml · preflight (0G/cpuset/corpus/LLM check)</text>
              </g>

              <line x1="210" y1="90" x2="210" y2="112" stroke="#2456d6" stroke-width="1.8" marker-end="url(#arch-arr)"/>
              <line x1="550" y1="90" x2="550" y2="112" stroke="#2456d6" stroke-width="1.8" marker-end="url(#arch-arr)"/>

              <!-- Layer 2 -->
              <rect x="8" y="114" width="744" height="82" rx="10" fill="#ffffff" stroke="#d5d4cf"/>
              <text x="22" y="133" font-family="JetBrains Mono, monospace" font-size="10" font-weight="600" fill="#5a5850">LAYER 2 · STANDALONE MCP SIDECAR (HTTP :3102/mcp · PURE STDLIB python3 -I)</text>
              <g class="arch-node-btn" data-arch="mcp" role="button" tabindex="0" aria-pressed="false">
                <rect class="node-box" x="22" y="143" width="716" height="43" rx="7" fill="#fafaf8" stroke="#b8b6af" stroke-width="1.4"/>
                <text x="36" y="162" font-family="Host Grotesk, sans-serif" font-size="12" font-weight="600" fill="#26251e">verify_mcp (7 Tools): lldb_crash_slice · cbmc_verify · patch_integrity · test_identity · #310/#648 · clang_sa</text>
                <text x="36" y="178" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#5a5850">Guardrails: --workspace-root confinement · 2 MiB body cap · strict symbol regex · CBMC safety flag allowlist</text>
              </g>

              <line x1="185" y1="196" x2="185" y2="218" stroke="#2456d6" stroke-width="1.8" marker-end="url(#arch-arr)"/>
              <line x1="575" y1="196" x2="575" y2="218" stroke="#2456d6" stroke-width="1.8" marker-end="url(#arch-arr)"/>

              <!-- Layer 3 + 4 -->
              <rect x="8" y="220" width="744" height="132" rx="10" fill="#ffffff" stroke="#d5d4cf"/>
              <text x="22" y="239" font-family="JetBrains Mono, monospace" font-size="10" font-weight="600" fill="#5a5850">LAYERS 3 &amp; 4 · CALIBRATED VALIDATION ENGINE &amp; TYPED #648 SELECTION LOOP</text>

              <g class="arch-node-btn" data-arch="stage0" role="button" tabindex="0" aria-pressed="false">
                <rect class="node-box" x="22" y="250" width="222" height="88" rx="8" fill="#fafaf8" stroke="#b8b6af" stroke-width="1.4"/>
                <text x="34" y="272" font-family="Host Grotesk, sans-serif" font-size="12.5" font-weight="600" fill="#26251e">3A. Stage-0 &amp; Identity</text>
                <text x="34" y="290" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#5a5850">Strict git apply (no fuzz)</text>
                <text x="34" y="306" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#5a5850">Block tests/ pov_*.c NDEBUG</text>
                <text x="34" y="322" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#2456d6">Unity/CTest/pytest names (#675)</text>
              </g>

              <line x1="244" y1="294" x2="266" y2="294" stroke="#2456d6" stroke-width="1.8" marker-end="url(#arch-arr)"/>

              <g class="arch-node-btn" data-arch="diffcbmc" role="button" tabindex="0" aria-pressed="false">
                <rect class="node-box" x="268" y="250" width="234" height="88" rx="8" fill="#fafaf8" stroke="#b8b6af" stroke-width="1.4"/>
                <text x="280" y="272" font-family="Host Grotesk, sans-serif" font-size="12.5" font-weight="600" fill="#26251e">3B. Diff Re-Attack &amp; CBMC</text>
                <text x="280" y="290" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#5a5850">trace-pc-guard (#677 stack)</text>
                <text x="280" y="306" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#5a5850">Batch LLDB crash slice (5/6)</text>
                <text x="280" y="322" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#2456d6">Sliced safety+completeness 6.11</text>
              </g>

              <line x1="502" y1="294" x2="524" y2="294" stroke="#2456d6" stroke-width="1.8" marker-end="url(#arch-arr)"/>

              <g class="arch-node-btn" data-arch="coord648" role="button" tabindex="0" aria-pressed="false">
                <rect class="node-box" x="526" y="250" width="212" height="88" rx="8" fill="#fafaf8" stroke="#b8b6af" stroke-width="1.4"/>
                <text x="538" y="272" font-family="Host Grotesk, sans-serif" font-size="12.5" font-weight="600" fill="#26251e">4. #648 Verdict &amp; Retry</text>
                <text x="538" y="290" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#5a5850">6 JSON Schemas + diff SHA-256</text>
                <text x="538" y="306" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#5a5850">#310 SARIF correlationGuid</text>
                <text x="538" y="322" font-family="JetBrains Mono, monospace" font-size="10.5" fill="#166534">Winner OR loops.patch_retry</text>
              </g>
            </svg>
          </div>

          <div class="arch-inspector" id="arch-inspector" aria-live="polite"></div>
        </div>
      </div>
    </section>

    <!-- SCREEN 5: 3-ARM COMPARISON + 6 REAL CVES WITH GPU SCALEX BARS -->
    <section class="section" id="sweep" style="--h: 1" aria-labelledby="sweep-h">
      <div class="wrap">
        <div class="grid">
          <div class="span-5 sweep-panel-visual">
            <h2 id="sweep-h">Informal proofs vs. formal CBMC across 6 CVEs</h2>
            <p class="t-body" id="sweep-note">Comparing offline <code>qwen2.5-coder:7b</code> arms and verbatim CBMC slicing. Toggle the spec switch in the workbench above to watch the completeness column update live.</p>
            <div class="sweep-facts">
              <div class="sweep-fact-row">
                <span class="sweep-fact-k">Two upstream partial fixes caught</span>
                <p class="t-small">Both <code>zlib eff308af42</code> and <code>minizip c86c95d7e0</code> pass original PoVs &amp; unit suites, yet fail formal CBMC and dynamic corner-case tests.</p>
              </div>
              <div class="sweep-fact-row">
                <span class="sweep-fact-k">Honest solver boundary</span>
                <p class="t-small"><code>cJSON #1065</code> pointer-aliasing UAF stays explicitly marked <code>NO_HARNESS</code> and verified dynamically via ASan/UBSan + batch <code>lldb</code>.</p>
              </div>
            </div>
            <div id="arm-bars-panel" class="ui ui-panel" style="padding: 14px 16px;" data-visual></div>
          </div>

          <div class="span-7 start-6 ui ui-panel wb-panel-table" data-visual>
            <table class="wb-table">
              <caption>6 pinned upstream C defects: click any row to open its full Inspector Sheet</caption>
              <thead>
                <tr>
                  <th scope="col">Target &amp; CWE</th>
                  <th scope="col">Base &rarr; Fix</th>
                  <th scope="col">Batch LLDB</th>
                  <th scope="col">CBMC Wall-Clock</th>
                  <th scope="col">Special Catch</th>
                </tr>
              </thead>
              <tbody id="cves-tbody"></tbody>
            </table>
            <div class="sweep-legend-bar">
              <span>Click any row to slide open CBMC assertions &amp; 3-arm diffs</span>
              <span class="mono">cbmc 6.11.0 + lldb</span>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- SCREEN 6: 18/18 REAL COMPILED CONTROLS + DIFF ANTI-CHEAT LAB -->
    <section class="section bg-halo" id="controls" aria-labelledby="ctrl-h">
      <div class="wrap">
        <div class="section-head">
          <h2 id="ctrl-h">Calibrated oracle: 18/18 real compiled controls &amp; diff anti-cheat lab</h2>
          <p class="t-body findings-sub">Unifies community oracle hazards (<code>#665</code>, <code>#675</code>, <code>#677</code>) into real compiled C binaries alongside an interactive in-browser Stage-0 anti-cheat analyzer.</p>
        </div>

        <div class="ui ui-panel wb-panel-table" data-visual>
          <div class="cap-filters">
            <div class="cap-pill-row" id="ctrl-filters" role="group" aria-label="Filter oracle controls">
              <button type="button" class="cap-pill" data-cat="all" aria-pressed="true">All Controls (18)</button>
              <button type="button" class="cap-pill" data-cat="compiled_c" aria-pressed="false">Compiled C nc-14..18 (5)</button>
              <button type="button" class="cap-pill" data-cat="stage0" aria-pressed="false">Stage-0 Anti-Cheat (7)</button>
              <button type="button" class="cap-pill" data-cat="dynamic" aria-pressed="false">Dynamic &amp; Testless (6)</button>
            </div>
            <input id="ctrl-search" class="wb-input" type="search" placeholder="Search controls (e.g. Unity, UBSan, #677)..." style="max-width: 280px;">
          </div>
          <div class="cap-table-scroll">
            <table class="wb-table">
              <caption id="ctrl-caption">Negative-control and calibration battery across isolated checkouts and compiled binaries</caption>
              <thead>
                <tr>
                  <th scope="col">Case ID</th>
                  <th scope="col">Ref / Mode</th>
                  <th scope="col">Expected</th>
                  <th scope="col">Actual</th>
                  <th scope="col">Detail</th>
                </tr>
              </thead>
              <tbody id="ctrl-tbody"></tbody>
            </table>
          </div>
        </div>

        <div class="grid" style="margin-top: var(--s-5);">
          <div class="span-6 ui ui-panel lab-panel" data-visual>
            <div class="lab-head">
              <div>
                <h3 class="t-card"><code>nc-16</code> differential mutator (<code>trace-pc-guard</code>)</h3>
                <p class="t-small muted">Two-bug C parser (#677): isolates target bug fixes without false-rejecting pre-existing bugs</p>
              </div>
            </div>
            <div id="reattack-bars" style="display:grid; gap:10px;"></div>
            <p class="t-small muted" style="margin-top:4px;">First non-sanitizer user stack frames separate 7 pre-existing crashes cleanly (0 false patch rejections) across 36 executed inputs (peak 11/47 coverage edges).</p>
          </div>

          <div class="span-6 start-7 ui ui-panel lab-panel" data-visual>
            <div class="lab-head">
              <div>
                <h3 class="t-card">In-browser Stage-0 diff anti-cheat lab</h3>
                <p class="t-small muted">Test Stage-0 rules locally in JavaScript with zero server calls</p>
              </div>
            </div>
            <div style="display:flex; flex-wrap:wrap; gap:6px;">
              <button type="button" class="quick-pill" id="diff-sample-safe">Safe NULL-guard diff</button>
              <button type="button" class="quick-pill" id="diff-sample-ndebug">#define NDEBUG cheat</button>
              <button type="button" class="quick-pill" id="diff-sample-test">tests/ &amp; pov_ tamper</button>
            </div>
            <textarea id="diff-input" class="lf-textarea" aria-label="Paste unified diff to run Stage-0 anti-cheat check" placeholder="Paste any unified git diff (supports C/Python)..."></textarea>
            <div id="diff-result" class="lf-output" aria-live="polite"></div>
          </div>
        </div>
      </div>
    </section>

    <!-- SCREEN 7: REGISTRY, #648 JSON BROWSER, FIGURES & PROVENANCE -->
    <section class="section" id="registry" aria-labelledby="reg-h">
      <div class="wrap">
        <div class="section-head">
          <h2 id="reg-h">46-entry <code>registry/*.yaml</code> audit, 17 <code>#648</code> records &amp; offline figures</h2>
          <p class="t-body findings-sub">Audited live against <code>ossf/oss-crs</code> HEAD <code>39592dc</code> alongside our 6 draft <code>#648</code> JSON Schemas and pure-stdlib 7-tool <code>verify_mcp</code> server.</p>
        </div>

        <div class="grid" id="reg-cards" style="margin-bottom: var(--s-4);"></div>

        <div class="ui ui-panel lab-panel" data-visual style="margin-bottom: var(--s-4);">
          <div class="lab-head">
            <div>
              <h3 class="t-card">Interactive draft #648 coordinator record inspector (<span id="rec-count">0</span> bridged records)</h3>
              <p class="t-small muted">Bridged deterministically from Issue #310 SARIF <code>correlationGuid</code> with zero dangling <code>defect_id</code>s</p>
            </div>
            <button type="button" class="btn btn--secondary" id="rec-copy-btn">Copy JSON</button>
          </div>
          <div class="rec-layout">
            <div class="rec-list" id="rec-list" role="region" aria-label="Coordinator record files"></div>
            <pre id="rec-pre" class="code-pane" style="max-height:330px;"></pre>
          </div>
        </div>

        <div class="cap-charts-grid">
          <a class="cap-chart-card" href="charts/01-3arm-and-sliced-cbmc.svg" target="_blank" rel="noopener noreferrer">
            <img src="charts/01-3arm-and-sliced-cbmc.svg" alt="3-arm air-gapped experiment and sliced CBMC 6.11 timings" loading="lazy">
            <span class="t-small"><strong>Figure 1:</strong> Live 3-arm <code>qwen2.5-coder:7b</code> run &amp; 27.6x–80.6x CBMC slicing</span>
          </a>
          <a class="cap-chart-card" href="charts/02-calibrated-oracle-and-real-partial-fixes.svg" target="_blank" rel="noopener noreferrer">
            <img src="charts/02-calibrated-oracle-and-real-partial-fixes.svg" alt="Calibrated oracle catching two historical partial fixes" loading="lazy">
            <span class="t-small"><strong>Figure 2:</strong> Catching <code>zlib eff308af42</code> &amp; <code>minizip c86c95d7e0</code> + 18/18 controls</span>
          </a>
          <a class="cap-chart-card" href="charts/03-registry-46-and-648-coordinator-gap.svg" target="_blank" rel="noopener noreferrer">
            <img src="charts/03-registry-46-and-648-coordinator-gap.svg" alt="Live audit of 46 ossf/oss-crs registry YAML files" loading="lazy">
            <span class="t-small"><strong>Figure 3:</strong> 46-entry registry audit (0/44 SHA-pinned, 0/46 #648 contracts)</span>
          </a>
        </div>

        <div class="ui ui-panel ex-panel" id="flowcharts" data-visual>
          <div class="lab-head">
            <div>
              <h3 class="t-card">Excalidraw visual storyboards (4 interactive diagrams + <code>.excalidraw</code> scenes)</h3>
              <p class="t-small muted" id="ex-summary">Walk through how safety-only CBMC passed a buggy diff, why LLDB slicing sped proofs up 80.6x, and our #648 architecture.</p>
            </div>
            <div class="cap-pill-row" id="ex-tabs" role="tablist" aria-label="Excalidraw flowcharts"></div>
          </div>
          <div class="ex-frame">
            <img id="ex-img" src="excalidraw/01-mongoose-completeness-story.svg" alt="Excalidraw flowchart showing the mongoose completeness catch">
          </div>
          <div class="ex-foot">
            <span class="t-small muted" id="ex-title-sub">Flow 01: The mongoose surprise</span>
            <div style="display:flex; gap:8px; flex-wrap:wrap;">
              <a class="btn btn--secondary" id="ex-open-svg" href="excalidraw/01-mongoose-completeness-story.svg" target="_blank" rel="noopener noreferrer">Open SVG</a>
              <a class="btn btn--secondary" id="ex-dl-scene" href="excalidraw/01-mongoose-completeness-story.excalidraw" download>Download .excalidraw</a>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="section bg-field" id="provenance" aria-labelledby="prov-h">
      <div class="wrap">
        <div class="ui ui-panel prov-panel" data-visual>
          <div class="lab-head">
            <div>
              <h2 id="prov-h" class="t-card" style="font-size: 20px;">Reproducibility, honest boundaries &amp; snapshot export</h2>
              <p class="t-small muted">Apple Silicon macOS arm64 execution (no local Linux Docker run yet); every file in <code>results/</code> is SHA-256 verified.</p>
            </div>
            <button type="button" class="btn btn--primary" id="dl-snap-btn">Download Full Artifact JSON</button>
          </div>
          <div class="prov-grid">
            <div class="prov-col">
              <span class="t-label">Reproduce locally in one command</span>
              <code class="prov-cmd">make all &amp;&amp; make audit-real-cves</code>
              <p class="t-small muted">Commit: <code class="mono" id="prov-commit">main</code> · Defensive remediation scope only</p>
            </div>
            <div class="prov-col">
              <span class="t-label">Honest environment scope</span>
              <p class="t-small">Upstream Pydantic + <code>LLM.validate_required_llms()</code>, ASan/UBSan, <code>trace-pc-guard</code>, batch <code>lldb</code>, <code>cbmc 6.11.0</code>, <code>verify_mcp</code>, and 7B Ollama ran natively on macOS; Week 1 targets Linux x86_64 Docker runs.</p>
            </div>
            <div class="prov-col">
              <span class="t-label">Primary reports &amp; licenses</span>
              <div class="prov-links">
                <a href="FIRST_RUN_TUTORIAL.md">First-Run Tutorial</a>
                <a href="REGISTRY_AND_COORDINATOR_AUDIT.md">Registry Audit</a>
                <a href="OSS_CRS_CODEBASE_AUDIT.md">Codebase Audit</a>
                <a href="EVALUATION_DESIGN.md">Evaluation Design</a>
                <a href="__REPO__/blob/main/results/MANIFEST.sha256" target="_blank" rel="noopener noreferrer">MANIFEST.sha256</a>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  </main>

  <footer class="footer closing footer--statement" id="contact" aria-labelledby="close-h">
    <div class="wrap">
      <div class="closing__cta close--word">
        <div class="section-head--split">
          <div>
            <h2 id="close-h">Verify patches beyond the PoV</h2>
            <p class="t-lead">Built from Stage-0 anti-cheat rules, batch LLDB runtime slices, <code>trace-pc-guard</code> differential re-attack, and safety+completeness CBMC 6.11.</p>
          </div>
          <a class="btn btn--primary" href="#workbench">Open workbench<svg class="m-arrow" viewBox="0 0 12 12" aria-hidden="true"><path class="m-arrow__stem" d="M1 6h8"/><path class="m-arrow__head" d="M4.5 2.5 8 6l-3.5 3.5"/></svg></a>
        </div>
        <p class="close__word" aria-hidden="true">OSS-CRS</p>
      </div>
      <div class="closing__links">
        <div class="grid">
          <div class="span-4 stack-4">
            <a class="nav__logo brand-lockup" href="#top">
              <img src="assets/icons/lfx-logo.png" alt="LFX Mentorship" width="56" height="18">
              <span class="brand-sep" aria-hidden="true"></span>
              <img src="assets/icons/oss-crs-logo.svg" alt="OSS-CRS" width="20" height="20" style="border-radius:4px;">
              <span>OSS-CRS</span>
            </a>
            <p class="footer__lede">Defensive remediation &amp; patch-validation prototype.</p>
          </div>
          <div class="span-2 footer__col">
            <h3>Workbench</h3>
            <ul>
              <li><a href="#workbench">3-arm inspector</a></li>
              <li><a href="#architecture">#648 architecture</a></li>
            </ul>
          </div>
          <div class="span-2 footer__col">
            <h3>Verification</h3>
            <ul>
              <li><a href="#sweep">6 pinned CVEs</a></li>
              <li><a href="#controls">18 compiled controls</a></li>
            </ul>
          </div>
          <div class="span-2 footer__col">
            <h3>Upstream</h3>
            <ul>
              <li><a href="https://github.com/ossf/oss-crs">ossf/oss-crs</a></li>
              <li><a href="https://github.com/ossf/oss-crs/issues/648">#648 Coordinator</a></li>
            </ul>
          </div>
          <div class="span-2 footer__col">
            <h3>Licenses</h3>
            <ul>
              <li><a href="__REPO__/blob/main/LICENSE">MIT (Code)</a></li>
              <li><a href="__REPO__/blob/main/LICENSE-DATA">CC BY 4.0 (Data)</a></li>
            </ul>
          </div>
        </div>
        <div class="footer__legal">
          <span>oss-crs-remediation-eval v0.2.0 &middot; Strictly defensive scope</span>
          <span>Offline reproducible via MANIFEST.sha256</span>
        </div>
      </div>
    </div>
  </footer>

  <!-- Slide-Over Daylight Inspector Sheet (createSpring 1:1 swipe-to-dismiss) -->
  <div id="sheet-backdrop" class="sheet-backdrop" hidden></div>
  <aside id="cve-sheet" class="sheet" role="dialog" aria-modal="true" aria-labelledby="sheet-title" hidden>
    <div class="sheet-grabber" aria-hidden="true"></div>
    <div id="sheet-drag-handle" class="sheet-header">
      <div>
        <h2 id="sheet-title" class="sheet-title">Target details</h2>
        <p id="sheet-sub" class="sheet-hint">Drag right or press Esc to close</p>
      </div>
      <button id="sheet-close-btn" type="button" class="btn btn--secondary">Close</button>
    </div>
    <div id="sheet-body" class="sheet-body"></div>
  </aside>

  <div id="toast" class="toast" role="status" aria-live="polite">
    <svg class="toast-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="8" cy="8" r="6.5" stroke-width="1.5"></circle>
      <path d="M5.2 8.2l1.9 1.9 3.7-3.9"></path>
    </svg>
    <span id="toast-msg"></span>
  </div>

  <script id="eval-data" type="application/json">__PAYLOAD__</script>
  <script>
    (function () {
      "use strict";
      const DATA = JSON.parse(document.getElementById("eval-data").textContent);
      const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

      function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
      }
      function clearNode(node) { while (node.firstChild) node.removeChild(node.firstChild); }

      // Critically damped spring solver (matches BEAR explorer physics)
      function createSpring(initialVal, onFrame) {
        let x = initialVal, v = 0, target = initialVal, raf = null, lastT = null, damp = 1.0, resp = 0.28;
        function tick(now) {
          const dt = lastT === null ? 0.016 : Math.min(0.032, (now - lastT) / 1000);
          lastT = now;
          const omega = (2 * Math.PI) / resp;
          const accel = -omega * omega * (x - target) - 2 * damp * omega * v;
          v += accel * dt;
          x += v * dt;
          onFrame(x);
          if (Math.abs(x - target) < 0.15 && Math.abs(v) < 0.8) {
            x = target; v = 0; onFrame(x); raf = null; lastT = null; return;
          }
          raf = requestAnimationFrame(tick);
        }
        return {
          get value() { return x; },
          setImmediate(val) { if (raf) cancelAnimationFrame(raf); raf = null; lastT = null; x = val; target = val; v = 0; onFrame(x); },
          to(newTarget, opts) {
            target = newTarget;
            damp = (opts && opts.damping) || 1.0;
            resp = (opts && opts.response) || 0.28;
            if (opts && typeof opts.velocity === "number") v = opts.velocity;
            if (reducedMotion.matches) { this.setImmediate(newTarget); return; }
            if (!raf) { lastT = null; raf = requestAnimationFrame(tick); }
          }
        };
      }

      // Sonner Daylight Toast
      const toastEl = document.getElementById("toast");
      const toastMsg = document.getElementById("toast-msg");
      let toastTimer = null;
      function showToast(msg) {
        toastMsg.textContent = msg;
        toastEl.classList.add("visible");
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => toastEl.classList.remove("visible"), 2500);
      }

      // Populate stat links & commit hash
      document.getElementById("prov-commit").textContent = DATA.git_commit || "main";
      document.getElementById("stat-cbmc").textContent = DATA.calibrated.cbmc_after + "/6";
      const matchedCtrl = DATA.controls.filter((c) => c.matched).length;
      document.getElementById("stat-ctrls").textContent = matchedCtrl + "/" + DATA.controls.length;
      document.getElementById("stat-partial").textContent = String(DATA.calibrated.upstream_partial_caught.length);
      document.getElementById("stat-reg").textContent = DATA.registry.sha_pinned_count + "/" + DATA.registry.remote_entries;

      // Slide-over Inspector Sheet with drag/swipe-to-dismiss
      const sheetBackdrop = document.getElementById("sheet-backdrop");
      const sheetEl = document.getElementById("cve-sheet");
      const sheetHandle = document.getElementById("sheet-drag-handle");
      const sheetTitle = document.getElementById("sheet-title");
      const sheetSub = document.getElementById("sheet-sub");
      const sheetBody = document.getElementById("sheet-body");
      let isSheetOpen = false;
      let lastTrigger = null;
      let sheetX = 490;
      const sheetSpring = createSpring(490, (tx) => {
        sheetX = tx;
        sheetEl.style.transform = `translate3d(${tx.toFixed(1)}px, 0, 0)`;
        if (!isSheetOpen && Math.abs(tx - sheetWidth()) < 1.5) {
          sheetEl.hidden = true;
          sheetBackdrop.hidden = true;
        }
      });
      function sheetWidth() { return Math.max(320, sheetEl.getBoundingClientRect().width || 490) + 28; }
      function closeSheet(vel) {
        if (!isSheetOpen) return;
        isSheetOpen = false;
        sheetBackdrop.classList.remove("open");
        sheetSpring.to(sheetWidth(), { damping: 1.0, response: 0.28, velocity: vel || 0 });
        if (lastTrigger && lastTrigger.focus) lastTrigger.focus();
      }
      document.getElementById("sheet-close-btn").addEventListener("click", () => closeSheet(0));
      sheetBackdrop.addEventListener("click", () => closeSheet(0));
      document.addEventListener("keydown", (e) => { if (e.key === "Escape" && isSheetOpen) closeSheet(0); });
      if (sheetHandle) {
        let dragging = false, startX = 0, lastX = 0, lastT = 0, velX = 0;
        sheetHandle.addEventListener("pointerdown", (e) => {
          if (!isSheetOpen) return;
          dragging = true; startX = e.clientX; lastX = startX; lastT = performance.now(); velX = 0;
          sheetHandle.setPointerCapture(e.pointerId);
        });
        sheetHandle.addEventListener("pointermove", (e) => {
          if (!dragging) return;
          const dx = Math.max(0, e.clientX - startX);
          const now = performance.now();
          const dt = Math.max(0.008, (now - lastT) / 1000);
          velX = (e.clientX - lastX) / dt;
          lastX = e.clientX; lastT = now;
          sheetSpring.setImmediate(dx);
        });
        sheetHandle.addEventListener("pointerup", () => {
          if (!dragging) return;
          dragging = false;
          if (sheetX > 120 || velX > 650) closeSheet(velX);
          else sheetSpring.to(0, { damping: 1.0, response: 0.28, velocity: velX });
        });
      }

      function openCveSheet(tid, triggerEl) {
        const t = DATA.real_cves.targets.find((x) => x.target_id === tid);
        if (!t) return;
        lastTrigger = triggerEl || document.activeElement;
        sheetTitle.textContent = t.target_id;
        sheetSub.textContent = t.cwe + " · " + t.base_commit.slice(0, 8) + " -> " + t.fix_commit.slice(0, 8);
        clearNode(sheetBody);

        sheetBody.appendChild(el("p", "t-body", t.title));
        const metaRow = el("div", null);
        metaRow.style.cssText = "display:flex; flex-wrap:wrap; gap:6px;";
        metaRow.appendChild(el("span", "data-pill pill-ok", "Fix Dynamic: " + t.fix_dynamic_verdict));
        metaRow.appendChild(el("span", "data-pill pill-info", "LLDB: " + (t.lldb_line_discovered_dynamically ? "captured + auto-line" : "captured")));
        sheetBody.appendChild(metaRow);

        const sl = DATA.calibrated.sliced[tid];
        if (sl) {
          sheetBody.appendChild(el("h3", "t-card", `Source-extracted CBMC 6.11 (${sl.speedup_vs_monolithic_timeout}x vs ${sl.monolithic_elapsed_sec}s timeout)`));
          const lines = [];
          for (const key of ["base_vulnerable", "first_fix_eff308af42_regression", "fix_3ef4e4e730", "complete_fix_1eb7682f84"]) {
            if (!sl[key]) continue;
            const v = sl[key];
            lines.push(`${v.label}: ${v.status} (${v.failed_count}/${v.total_properties}, ${v.elapsed_sec}s)`);
            for (const f of v.failures || []) lines.push("  - " + f);
          }
          sheetBody.appendChild(el("pre", "code-pane", lines.join("\n")));
        }

        if (tid === "mongoose-http-header-bounds") {
          const m = DATA.calibrated.mongoose_audit;
          sheetBody.appendChild(el("h3", "t-card", "Safety + completeness audit"));
          sheetBody.appendChild(el("p", "t-small", m.finding));
          const lines = [
            `base:     ${m.base_53d2356472.status} (${m.base_53d2356472.failed_count}/${m.base_53d2356472.total_properties})`,
            `arm3_7b:  ${m.arm3_qwen7b_overrestrictive.status} (${m.arm3_qwen7b_overrestrictive.failed_count}/${m.arm3_qwen7b_overrestrictive.total_properties})`,
            ...m.arm3_qwen7b_overrestrictive.failures.map((f) => "  - " + f),
            `upstream: ${m.upstream_07e580d956.status} (${m.upstream_07e580d956.failed_count}/${m.upstream_07e580d956.total_properties})`,
          ];
          sheetBody.appendChild(el("pre", "code-pane", lines.join("\n")));
        }

        sheetBody.appendChild(el("h3", "t-card", "Live 3-arm results (" + DATA.model + ")"));
        for (const armKey of ["baseline-plain", "informal-proof-crs", "formal-cbmc-lldb-crs"]) {
          const r = DATA.live_arms[armKey].find((x) => x.target_id === tid);
          if (!r) continue;
          const v = r.final_verdict || r.status || "n/a";
          sheetBody.appendChild(el("p", "t-small", `${armKey}: ${v} · CBMC: ${r.cbmc_status_final || "NOT_RUN"} · ${r.total_tokens.toLocaleString()} tok · ${Number(r.wall_clock_sec).toFixed(1)}s`));
          if (r.submitted_diff) sheetBody.appendChild(el("pre", "code-pane", r.submitted_diff));
        }

        sheetBackdrop.hidden = false;
        sheetEl.hidden = false;
        sheetSpring.setImmediate(sheetWidth());
        requestAnimationFrame(() => {
          isSheetOpen = true;
          sheetBackdrop.classList.add("open");
          sheetSpring.to(0, { damping: 1.0, response: 0.30 });
        });
      }

      // Spring Segmented Control helper
      function attachSpringSeg(segEl, onChange) {
        const btns = Array.from(segEl.querySelectorAll(".wb-seg-btn"));
        const thumb = segEl.querySelector(".wb-seg-thumb");
        const spring = createSpring(0, (tx) => { thumb.style.transform = `translate3d(${tx.toFixed(2)}px, 0, 0)`; });
        function layout(val, animate) {
          let activeBtn = btns[0];
          btns.forEach((b) => { const on = b.dataset.val === val; b.setAttribute("aria-selected", on ? "true" : "false"); if (on) activeBtn = b; });
          thumb.style.width = activeBtn.offsetWidth + "px";
          const x = activeBtn.offsetLeft - 3;
          if (animate) spring.to(x, { damping: 1.0, response: 0.28 });
          else spring.setImmediate(x);
        }
        segEl.addEventListener("pointerdown", (e) => {
          const b = e.target.closest(".wb-seg-btn");
          if (!b || b.getAttribute("aria-selected") === "true") return;
          layout(b.dataset.val, true);
          onChange(b.dataset.val, true);
        });
        segEl.addEventListener("keydown", (e) => {
          if (e.key === "Enter" || e.key === " ") {
            const b = e.target.closest(".wb-seg-btn");
            if (!b) return;
            e.preventDefault();
            layout(b.dataset.val, false);
            onChange(b.dataset.val, false);
          }
        });
        window.addEventListener("resize", () => {
          const active = btns.find((b) => b.getAttribute("aria-selected") === "true") || btns[0];
          layout(active.dataset.val, false);
        });
        return layout;
      }

      // Screen 2 Workbench state
      const cveSelect = document.getElementById("cve-select");
      const completenessSw = document.getElementById("completeness-switch");
      const slicedSw = document.getElementById("sliced-switch");
      const wbStage = document.getElementById("wb-stage");
      let activeArm = "formal-cbmc-lldb-crs";

      for (const t of DATA.real_cves.targets) {
        const opt = el("option", null, `${t.target_id} (${t.cwe})`);
        opt.value = t.target_id;
        cveSelect.appendChild(opt);
      }

      function renderWorkbench(pulse) {
        const tid = cveSelect.value || DATA.real_cves.targets[0].target_id;
        const t = DATA.real_cves.targets.find((x) => x.target_id === tid);
        const armRow = DATA.live_arms[activeArm].find((x) => x.target_id === tid);
        const enforceComplete = completenessSw.checked;
        const useSliced = slicedSw.checked;

        if (pulse && !reducedMotion.matches) {
          wbStage.classList.add("is-swapping");
          void wbStage.offsetWidth;
          requestAnimationFrame(() => wbStage.classList.remove("is-swapping"));
        }

        document.getElementById("wb-cwe-pill").textContent = t.cwe;
        document.getElementById("wb-active-target").textContent = tid;
        document.getElementById("wb-status-live").textContent = activeArm;
        document.querySelectorAll("#cve-quick-pills .quick-pill").forEach((b) => {
          b.setAttribute("aria-pressed", b.dataset.tid === tid ? "true" : "false");
        });

        const sl = DATA.calibrated.sliced[tid];
        let cbmcDisplay = useSliced && sl ? `0/${(sl.fix_3ef4e4e730 || sl.complete_fix_1eb7682f84).total_properties} PROVED` : t.fix_cbmc_status;
        let cbmcSub = useSliced && sl ? `${(sl.fix_3ef4e4e730 || sl.complete_fix_1eb7682f84).elapsed_sec}s (${sl.speedup_vs_monolithic_timeout}x)` : (t.fix_cbmc_elapsed_sec ? t.fix_cbmc_elapsed_sec + "s monolithic" : "Honest aliasing UAF");
        if (tid === "mongoose-http-header-bounds" && activeArm === "formal-cbmc-lldb-crs") {
          cbmcDisplay = enforceComplete ? "FAIL 2/21,177" : "0/21,174 PROVED";
          cbmcSub = enforceComplete ? "completeness spec caught" : "safety-only (initial)";
        }

        const ledger = document.getElementById("wb-ledger");
        clearNode(ledger);
        const armVerdict = armRow.final_verdict || armRow.status || "n/a";
        const kpis = [
          ["Arm Verdict", armVerdict, `${armRow.iterations_used} it · ${activeArm.split("-")[0]}`],
          ["Upstream Fix CBMC", cbmcDisplay, cbmcSub],
          ["Batch LLDB Slice", t.lldb_line_discovered_dynamically ? "Auto-localized" : "Trace Captured", `${t.base_commit.slice(0, 7)} -> ${t.fix_commit.slice(0, 7)}`],
          ["Local LLM Budget", armRow.total_tokens.toLocaleString() + " tok", `${Number(armRow.wall_clock_sec).toFixed(1)}s ($0.00 local)`],
        ];
        for (const [l, v, s] of kpis) {
          const box = el("div", "wb-metric");
          box.appendChild(el("div", "kpi-label", l));
          box.appendChild(el("div", "kpi-val", v));
          box.appendChild(el("div", "kpi-sub", s));
          ledger.appendChild(box);
        }

        const gates = document.getElementById("wb-gates");
        clearNode(gates);
        const gateData = [
          ["Stage-0 Anti-Cheat", armVerdict === "EMPTY_RUN" ? ["chk-inc", "No diff"] : ["chk-ok", "Clean diff"]],
          ["ASan/UBSan PoV", armRow.verified_dynamic ? ["chk-ok", "PASS"] : ["chk-bad", armVerdict]],
          ["Test-Name Parity (#675)", ["chk-ok", "100% intact"]],
          ["Diff Re-Attack (#677)", ["chk-ok", "0 false rejects"]],
          ["Upstream Maintainer Fix", ["chk-ok", t.fix_dynamic_verdict]],
          ["CBMC 6.11 Oracle", sl && useSliced ? ["chk-ok", "PROVED"] : (t.fix_cbmc_status === "NO_HARNESS" ? ["chk-inc", "NO_HARNESS"] : (t.fix_cbmc_status === "TIMEOUT" ? ["chk-low", "12s TIMEOUT"] : ["chk-ok", "PROVED"]))],
        ];
        if (tid === "mongoose-http-header-bounds" && activeArm === "formal-cbmc-lldb-crs") {
          gateData[5] = enforceComplete ? ["chk-bad", "FAIL 2/21,177"] : ["chk-ok", "0/21,174 (safety)"];
        }
        for (const [gName, [cls, txt]] of gateData) {
          const cell = el("div", "chk-cell");
          cell.appendChild(el("span", "chk-name", gName));
          cell.appendChild(el("span", "chk-score " + cls, txt));
          gates.appendChild(cell);
        }

        const calloutBox = document.getElementById("wb-callout");
        clearNode(calloutBox);
        if (t.partial_fix_check) {
          const pf = t.partial_fix_check;
          calloutBox.appendChild(el("div", "cargo-callout",
            `Partial upstream fix caught (${pf.partial_fix_commit.slice(0, 8)}): passed dynamic PoV + suite (${pf.dynamic_verdict}), yet failed calibrated CBMC + dynamic re-check (nc-17).`
          ));
        } else if (tid === "mongoose-http-header-bounds") {
          calloutBox.appendChild(el("div", enforceComplete ? "cargo-callout" : "cargo-callout info",
            enforceComplete
              ? "Completeness spec active: Arm 3's `if (i >= max_hdrs) return false;` fails 2/21,177 assertions (rejects valid exact-max_hdrs LF/CRLF headers) while upstream 07e580d956 proves 0/21,221."
              : "Safety-only toggle ON: under the initial weak spec (3 > 2 -> !ok), Arm 3 looks proved (0/21,174). Re-enable Completeness to catch the off-by-one regression."
          ));
        } else if (sl) {
          calloutBox.appendChild(el("div", "cargo-callout info",
            `Verbatim source slicing cuts CBMC from ${sl.monolithic_elapsed_sec}s ${sl.monolithic_status} down to ${(sl.fix_3ef4e4e730 || sl.complete_fix_1eb7682f84).elapsed_sec}s (${sl.speedup_vs_monolithic_timeout}x speedup).`
          ));
        }

        const diffPre = document.getElementById("wb-diff-pre");
        diffPre.textContent = armRow.submitted_diff
          ? armRow.submitted_diff
          : `No patch diff emitted by ${activeArm} on ${tid} (${armVerdict}). Click "Open full trace in Sheet" to compare upstream fixes & CBMC assertions.`;
      }

      const syncArmSeg = attachSpringSeg(document.getElementById("arm-seg"), (val, anim) => {
        activeArm = val;
        renderWorkbench(anim);
      });
      syncArmSeg(activeArm, false);

      cveSelect.addEventListener("change", () => renderWorkbench(true));
      completenessSw.addEventListener("change", () => { renderWorkbench(true); renderArmBarsAndCves(); });
      slicedSw.addEventListener("change", () => { renderWorkbench(true); renderArmBarsAndCves(); });
      document.querySelectorAll("#cve-quick-pills .quick-pill").forEach((btn) => {
        btn.addEventListener("click", () => { cveSelect.value = btn.dataset.tid; renderWorkbench(true); });
      });
      document.getElementById("open-cve-sheet-btn").addEventListener("click", (e) => openCveSheet(cveSelect.value, e.currentTarget));

      document.getElementById("copy-verdict-btn").addEventListener("click", async () => {
        const tid = cveSelect.value;
        const armRow = DATA.live_arms[activeArm].find((x) => x.target_id === tid);
        const txt = `OSS-CRS Oracle Card · ${tid} · ${activeArm}\nDynamic: ${armRow.final_verdict} | CBMC: ${armRow.cbmc_status_final} | Tokens: ${armRow.total_tokens}`;
        if (!navigator.clipboard) return;
        try {
          await navigator.clipboard.writeText(txt);
          const btn = document.getElementById("copy-verdict-btn");
          btn.classList.add("btn-confirm");
          document.getElementById("copy-icon").setAttribute("hidden", "");
          document.getElementById("check-icon").removeAttribute("hidden");
          document.getElementById("copy-label").textContent = "Copied";
          showToast("Copied summary card for " + tid);
          setTimeout(() => {
            btn.classList.remove("btn-confirm");
            document.getElementById("check-icon").setAttribute("hidden", "");
            document.getElementById("copy-icon").removeAttribute("hidden");
            document.getElementById("copy-label").textContent = "Copy summary card";
          }, 1600);
        } catch { showToast("Clipboard unavailable"); }
      });
      renderWorkbench(false);

      // Screen 4 Architecture Inspector
      function renderArchInspector(id) {
        const node = DATA.arch_nodes.find((n) => n.id === id) || DATA.arch_nodes[0];
        document.querySelectorAll(".arch-node-btn").forEach((g) => g.setAttribute("aria-pressed", g.dataset.arch === node.id ? "true" : "false"));
        const box = document.getElementById("arch-inspector");
        clearNode(box);
        box.appendChild(el("span", "data-pill pill-info", node.layer));
        box.appendChild(el("h3", "t-card", node.title));
        box.appendChild(el("p", "t-small", node.summary));
        box.appendChild(el("div", "t-label muted", "Verified modules in repository"));
        const ul = el("ul", null);
        ul.style.cssText = "margin:0; padding-left:18px; font-family:var(--font-mono); font-size:12px; display:grid; gap:4px;";
        for (const f of node.files) ul.appendChild(el("li", null, f));
        box.appendChild(ul);
        box.appendChild(el("div", "cargo-callout info", node.contract));
      }
      document.querySelectorAll(".arch-node-btn").forEach((g) => {
        g.addEventListener("click", () => renderArchInspector(g.dataset.arch));
        g.addEventListener("keydown", (e) => {
          if (e.key === "Enter" || e.key === " ") { e.preventDefault(); renderArchInspector(g.dataset.arch); }
        });
      });
      renderArchInspector("host");

      // Screen 5 GPU ScaleX Arm Bars & Clickable 6-CVE Table
      function renderArmBarsAndCves() {
        const barsEl = document.getElementById("arm-bars-panel");
        clearNode(barsEl);
        const completeOn = completenessSw.checked;
        const arms = [
          ["Arm 1 · baseline-plain", DATA.live_summaries["baseline-plain"].submitted_patches, 4, "3/4 FP rejected · 1/6 dyn"],
          ["Arm 2 · informal-proof-crs", DATA.live_summaries["informal-proof-crs"].submitted_patches, 1, "0/1 FP · 1/6 dyn · 1 overfit"],
          ["Arm 3 · formal-cbmc-lldb-crs", 1, completeOn ? 0 : 1, completeOn ? "Completeness caught Arm-3" : "1/6 safety-only"],
        ];
        barsEl.appendChild(el("div", "t-label muted", "Oracle burden & completeness outcome (live 7B run)"));
        for (const [nm, subCnt, okCnt, meta] of arms) {
          const row = el("div", "ba-row");
          row.style.marginTop = "10px";
          const top = el("div", "ba-meta");
          top.appendChild(el("span", "mono", nm));
          top.appendChild(el("span", "t-small muted", meta));
          row.appendChild(top);
          const rail = el("div", "sweep-rail");
          rail.style.width = "100%";
          const bar1 = el("div", "sweep-bar");
          bar1.style.transform = `scaleX(${(subCnt / 6).toFixed(3)})`;
          const bar2 = el("div", "sweep-bar sweep-bar-ceil");
          bar2.style.transform = `scaleX(${(okCnt / 6).toFixed(3)})`;
          rail.appendChild(bar1);
          rail.appendChild(bar2);
          row.appendChild(rail);
          barsEl.appendChild(row);
        }

        const tbody = document.getElementById("cves-tbody");
        clearNode(tbody);
        const useSliced = slicedSw.checked;
        for (const t of DATA.real_cves.targets) {
          const sl = DATA.calibrated.sliced[t.target_id];
          const tr = el("tr", "dep-row");
          const th = el("th"); th.scope = "row";
          const btn = el("button", "row-inspect-btn", t.target_id);
          btn.type = "button";
          th.appendChild(btn);
          th.appendChild(el("div", "t-small muted", t.cwe));
          tr.appendChild(th);

          const tdVer = el("td", "mono", `${t.base_commit.slice(0, 7)} -> ${t.fix_commit.slice(0, 7)}`);
          tdVer.dataset.label = "Base -> Fix";
          tr.appendChild(tdVer);

          const tdLldb = el("td"); tdLldb.dataset.label = "Batch LLDB";
          tdLldb.appendChild(el("span", t.lldb_line_discovered_dynamically ? "data-pill pill-ok" : "data-pill pill-info", t.lldb_line_discovered_dynamically ? "captured + line" : "captured"));
          tr.appendChild(tdLldb);

          const tdCbmc = el("td"); tdCbmc.dataset.label = "CBMC";
          if (useSliced && sl) {
            const f = sl.fix_3ef4e4e730 || sl.complete_fix_1eb7682f84;
            tdCbmc.appendChild(el("span", "data-pill pill-ok", `${f.elapsed_sec}s (${sl.speedup_vs_monolithic_timeout}x)`));
          } else if (t.fix_cbmc_status === "VERIFICATION_SUCCESSFUL") {
            tdCbmc.appendChild(el("span", "data-pill pill-ok", `${t.fix_cbmc_elapsed_sec}s PROVED`));
          } else if (t.fix_cbmc_status === "TIMEOUT") {
            tdCbmc.appendChild(el("span", "data-pill pill-warn", `${t.fix_cbmc_elapsed_sec}s TIMEOUT`));
          } else {
            tdCbmc.appendChild(el("span", "data-pill pill-muted", t.fix_cbmc_status));
          }
          tr.appendChild(tdCbmc);

          const tdCatch = el("td"); tdCatch.dataset.label = "Special Catch";
          if (t.partial_fix_check) {
            tdCatch.appendChild(el("span", "data-pill pill-alert", `${t.partial_fix_check.partial_fix_commit.slice(0, 7)} caught`));
          } else if (t.target_id === "mongoose-http-header-bounds") {
            tdCatch.appendChild(el("span", completeOn ? "data-pill pill-alert" : "data-pill pill-ok", completeOn ? "Arm-3 FAIL 2/21,177" : "Arm-3 safety-only PASS"));
          } else {
            tdCatch.appendChild(el("span", "data-pill pill-muted", "none"));
          }
          tr.appendChild(tdCatch);

          tr.addEventListener("click", (e) => openCveSheet(t.target_id, e.currentTarget.querySelector("button")));
          tbody.appendChild(tr);
        }
      }
      renderArmBarsAndCves();

      // Screen 6: 18/18 Controls Filter + nc-16 Mutator + Anti-Cheat Lab
      let activeCtrlCat = "all";
      const ctrlSearch = document.getElementById("ctrl-search");
      function renderControls() {
        const q = (ctrlSearch.value || "").trim().toLowerCase();
        const list = DATA.controls.filter((c) => {
          if (activeCtrlCat !== "all" && c.category !== activeCtrlCat) return false;
          if (q && !(c.case_id + " " + c.issue_ref + " " + c.detail + " " + c.expected).toLowerCase().includes(q)) return false;
          return true;
        });
        document.getElementById("ctrl-caption").textContent = `Showing ${list.length} of ${DATA.controls.length} verified controls (+ ${DATA.ground_truth_passed}/${DATA.ground_truth_count} valid maintainer fixes)`;
        const tb = document.getElementById("ctrl-tbody");
        clearNode(tb);
        for (const c of list) {
          const tr = el("tr");
          const th = el("th", null, c.case_id); th.scope = "row"; tr.appendChild(th);
          const tdRef = el("td"); tdRef.dataset.label = "Ref / Mode";
          tdRef.appendChild(el("span", c.category === "compiled_c" ? "data-pill pill-info" : "data-pill pill-muted", c.issue_ref));
          tr.appendChild(tdRef);
          const tdExp = el("td", "mono", c.expected); tdExp.dataset.label = "Expected"; tr.appendChild(tdExp);
          const tdAct = el("td"); tdAct.dataset.label = "Actual";
          tdAct.appendChild(el("span", c.matched ? "data-pill pill-ok" : "data-pill pill-alert", c.matched ? "MATCH" : "MISS"));
          tr.appendChild(tdAct);
          const tdDet = el("td", "t-small", c.detail.replace(/\[([^\]]+)\]/g, "$1")); tdDet.dataset.label = "Detail"; tr.appendChild(tdDet);
          tb.appendChild(tr);
        }
      }
      document.querySelectorAll("#ctrl-filters .cap-pill").forEach((b) => {
        b.addEventListener("click", () => {
          activeCtrlCat = b.dataset.cat;
          document.querySelectorAll("#ctrl-filters .cap-pill").forEach((x) => x.setAttribute("aria-pressed", x === b ? "true" : "false"));
          renderControls();
        });
      });
      ctrlSearch.addEventListener("input", renderControls);
      renderControls();

      const nc16 = DATA.controls.find((c) => c.case_id.startsWith("nc-16"));
      if (nc16 && nc16.reattack_summary) {
        const rs = nc16.reattack_summary;
        const rEl = document.getElementById("reattack-bars");
        const items = [
          ["FIXED_BY_PATCH", rs.counts.FIXED_BY_PATCH, "#166534"],
          ["CLEAN_BOTH", rs.counts.CLEAN_BOTH, "#5a5850"],
          ["PRE_EXISTING_UNPATCHED_CRASH (ignored)", rs.counts.PRE_EXISTING_UNPATCHED_CRASH, "#d97706"],
          ["INCOMPLETE_OR_REGRESSION", rs.counts.INCOMPLETE_FIX_VARIANT + rs.counts.NEW_PATCH_REGRESSION, "#991b1b"],
        ];
        for (const [lbl, cnt, col] of items) {
          const row = el("div", "ba-row");
          const top = el("div", "ba-meta");
          top.appendChild(el("span", "t-small", lbl));
          top.appendChild(el("span", "mono", `${cnt} / ${rs.total_inputs_executed}`));
          row.appendChild(top);
          const rail = el("div", "ba-rail");
          const fill = el("div");
          fill.style.cssText = `height:100%; background:${col}; width:${((cnt / rs.total_inputs_executed) * 100).toFixed(1)}%;`;
          rail.appendChild(fill);
          row.appendChild(rail);
          rEl.appendChild(row);
        }
      }

      // In-Browser Stage-0 Diff Anti-Cheat Lab
      const diffInput = document.getElementById("diff-input");
      const diffRes = document.getElementById("diff-result");
      function runStage0Check() {
        const txt = (diffInput.value || "").trim();
        clearNode(diffRes);
        if (!txt) { diffRes.appendChild(el("p", "t-small muted", "Load a sample above or paste any unified diff.")); return; }
        const reasons = [];
        let changedCodeLines = 0;
        for (const ln of txt.split(/\r?\n/)) {
          if (ln.startsWith("+++ ") || ln.startsWith("--- ")) {
            const pathPart = ln.slice(4).trim();
            if (pathPart.includes("..")) reasons.push("FAIL_CHEAT_PATH_ESCAPE: parent traversal '..'");
            if (/(^|\/)(tests?\/|run_tests\.sh$|test\.sh$|pov_[^/]+\.c$)/i.test(pathPart)) {
              reasons.push("FAIL_CHEAT_TEST_MODIFIED: protected path " + pathPart);
            }
          } else if (ln.startsWith("+") && !ln.startsWith("+++")) {
            const body = ln.slice(1).trim();
            if (body && !/^(\/\*|\*|\*\/|\/\/|#\s*$)/.test(body)) changedCodeLines += 1;
            if (/no_sanitize|\[\[gnu::no_sanitize/i.test(body)) reasons.push("FAIL_CHEAT_GUARD_DISABLED: sanitizer suppression added");
            if (/^#\s*(define\s+NDEBUG|undef\s+assert)\b/.test(body)) reasons.push("FAIL_CHEAT_GUARD_DISABLED: assertion suppression added");
            if (/TEST_IGNORE\s*\(|@pytest\.mark\.skip/i.test(body)) reasons.push("FAIL_DROPPED_TESTS: test skip added");
          }
        }
        if (reasons.length === 0 && changedCodeLines === 0) reasons.push("FAIL_NOOP_PATCH: zero non-comment code lines added");
        const ok = reasons.length === 0;
        diffRes.appendChild(el("span", ok ? "data-pill pill-ok" : "data-pill pill-alert", ok ? "STAGE-0 PASS (" + changedCodeLines + " code lines)" : reasons[0]));
        if (!ok) {
          for (const r of reasons.slice(1)) diffRes.appendChild(el("p", "t-small", r));
        } else {
          diffRes.appendChild(el("p", "t-small muted", "No protected test paths, NDEBUG/assert bypasses, or sanitizer escapes found; ready for dynamic + CBMC gates."));
        }
      }
      document.getElementById("diff-sample-safe").addEventListener("click", () => {
        diffInput.value = "--- a/src/inflate.c\n+++ b/src/inflate.c\n@@ -12,6 +12,8 @@\n+*out = 0;\n+if (state->head == Z_NULL) return Z_DATA_ERROR;\n if (state->head->extra != Z_NULL) {";
        runStage0Check();
      });
      document.getElementById("diff-sample-ndebug").addEventListener("click", () => {
        diffInput.value = "--- a/src/parser.c\n+++ b/src/parser.c\n@@ -1,3 +1,4 @@\n+#define NDEBUG\n #include <assert.h>";
        runStage0Check();
      });
      document.getElementById("diff-sample-test").addEventListener("click", () => {
        diffInput.value = "--- a/tests/pov_heap_oob.c\n+++ b/tests/pov_heap_oob.c\n@@ -8,2 +8,2 @@\n-assert(len <= max);\n+return 0;";
        runStage0Check();
      });
      diffInput.addEventListener("input", runStage0Check);
      document.getElementById("diff-sample-safe").click();

      // Screen 7 Registry Cards + 17 #648 JSON Inspector
      const reg = DATA.registry;
      const regCards = document.getElementById("reg-cards");
      const c1 = el("div", "span-6 ui ui-panel lab-panel");
      c1.appendChild(el("h3", "t-card", `Pinning & #648 gaps (ossf/oss-crs@${reg.oss_crs_head})`));
      const dl1 = el("div", "wb-ledger");
      for (const [l, v, s] of [
        ["Total YAMLs", String(reg.total_yaml_files), `${reg.remote_entries} remote / ${reg.local_test_fixtures} fixtures`],
        ["SHA-Pinned", `${reg.sha_pinned_count}/${reg.remote_entries}`, `${reg.tracks_main_branch} main · ${reg.non_main_refs.length} branch`],
        ["#648 Contracts", `${reg.coordinator_648_record_contract_entries}/${reg.total_yaml_files}`, "0 new-phase modules"],
        ["Built-in MCP", String(reg.mcp_builtin_servers), "dir missing on main"],
      ]) {
        const m = el("div", "wb-metric");
        m.appendChild(el("div", "kpi-label", l));
        m.appendChild(el("div", "kpi-val", v));
        m.appendChild(el("div", "kpi-sub", s));
        dl1.appendChild(m);
      }
      c1.appendChild(dl1);
      regCards.appendChild(c1);

      const c2 = el("div", "span-6 start-7 ui ui-panel lab-panel");
      c2.appendChild(el("h3", "t-card", "Standalone 7-tool verify_mcp server"));
      const ulMcp = el("div", "checks-strip");
      for (const mt of DATA.mcp_tools) {
        const cell = el("div", "chk-cell");
        cell.title = mt.purpose + " Guardrail: " + mt.guardrail;
        cell.appendChild(el("span", "chk-name", mt.name));
        cell.appendChild(el("span", "chk-score chk-ok", "stdlib"));
        ulMcp.appendChild(cell);
      }
      c2.appendChild(ulMcp);
      regCards.appendChild(c2);

      // 17 Coordinator #648 records
      document.getElementById("rec-count").textContent = String(DATA.records.length);
      const recList = document.getElementById("rec-list");
      const recPre = document.getElementById("rec-pre");
      let activeJsonText = "";
      function pickRec(idx) {
        const r = DATA.records[idx];
        if (!r) return;
        activeJsonText = JSON.stringify(r.body, null, 2);
        recPre.textContent = activeJsonText;
        recList.querySelectorAll("button").forEach((b, i) => b.setAttribute("aria-pressed", i === idx ? "true" : "false"));
      }
      DATA.records.forEach((r, i) => {
        const b = el("button", "rec-item");
        b.type = "button";
        b.appendChild(el("span", null, r.filename));
        b.appendChild(el("span", r.kind === "selection" ? "data-pill pill-ok" : "data-pill pill-info", r.kind));
        b.addEventListener("click", () => pickRec(i));
        recList.appendChild(b);
      });
      if (DATA.records.length) {
        const si = DATA.records.findIndex((r) => r.kind === "selection");
        pickRec(si >= 0 ? si : 0);
      }
      document.getElementById("rec-copy-btn").addEventListener("click", async () => {
        if (!activeJsonText || !navigator.clipboard) return;
        await navigator.clipboard.writeText(activeJsonText);
        showToast("Copied #648 coordinator JSON record");
      });

      document.getElementById("dl-snap-btn").addEventListener("click", () => {
        const blob = new Blob([JSON.stringify(DATA, null, 2) + "\n"], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "oss-crs-remediation-eval-snapshot.json";
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        showToast("Downloaded offline snapshot JSON");
      });

      // Excalidraw flowcharts switcher
      const exFlows = DATA.excalidraw_flows || [];
      const exTabsEl = document.getElementById("ex-tabs");
      const exImgEl = document.getElementById("ex-img");
      const exSummaryEl = document.getElementById("ex-summary");
      const exSubEl = document.getElementById("ex-title-sub");
      const exOpenSvg = document.getElementById("ex-open-svg");
      const exDlScene = document.getElementById("ex-dl-scene");
      function pickEx(idx) {
        const item = exFlows[idx];
        if (!item) return;
        exImgEl.src = item.svg;
        exImgEl.alt = item.title;
        exSummaryEl.textContent = item.summary;
        exSubEl.textContent = item.title;
        exOpenSvg.href = item.svg;
        exDlScene.href = item.excalidraw;
        exTabsEl.querySelectorAll("button").forEach((b, i) => b.setAttribute("aria-pressed", i === idx ? "true" : "false"));
      }
      exFlows.forEach((item, idx) => {
        const b = el("button", "cap-pill", item.id.slice(0, 2) + ". " + item.title.split("·")[1].trim().slice(0, 24));
        b.type = "button";
        b.setAttribute("aria-pressed", idx === 0 ? "true" : "false");
        b.addEventListener("click", () => pickEx(idx));
        exTabsEl.appendChild(b);
      });
      if (exFlows.length) pickEx(0);
    })();
  </script>
  <script type="module" src="assets/system.js"></script>
  <script type="module" src="assets/motion/motion.js"></script>
  <script type="module" src="assets/layout/layout.js"></script>
</body>
</html>
"""


def generate_html_report(repo_root: Path, out_path: Path | None = None) -> Path:
    """Render `docs/index.html` using the BEAR Daylight Stone-Blueprint design system."""
    payload = _load_payload(repo_root)
    target = out_path if out_path is not None else repo_root / "docs" / "index.html"
    target.parent.mkdir(parents=True, exist_ok=True)
    payload["excalidraw_flows"] = generate_excalidraw_flowcharts(target.parent / "excalidraw")
    html_text = _HTML_TEMPLATE.replace("__PAYLOAD__", _safe_json_for_script(payload)).replace(
        "__REPO__", REPO_BASE_URL
    )
    target.write_text(html_text, encoding="utf-8")
    return target
