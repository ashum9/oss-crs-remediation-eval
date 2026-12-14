# SPDX-License-Identifier: MIT
"""MIT Lincoln Laboratory #648 Coordinator-native typed records & Issue #310 SARIF bridge.

Implements the modular typed-record contract proposed in `ossf/oss-crs#648`
("Coordinating CRSs in phases: CI pipelines and campaign mode") based on the public
Issue #648 design specification so `patch-validation` and `patch-selection` modules
exchange strictly typed JSON records through `libCRS` with a deterministic bridge
from `@azchin`'s Issue #310 SARIF 2.1.0 `bug-candidate` `correlationGuid` schema.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

RECORD_SCHEMA_VERSION = "0.2.0-draft-648"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stable_record_id(kind: str, seed: str) -> str:
    digest = hashlib.sha256(f"{kind}:{seed}".encode("utf-8")).hexdigest()[:16]
    return f"{kind}-{digest}"


class CoordinatorRecordHeader(BaseModel):
    """Common envelope header required by `ossf/oss-crs#648` on every typed record."""

    schema_version: str = RECORD_SCHEMA_VERSION
    kind: str
    id: str
    producer: str
    created_at: str = Field(default_factory=_utc_now_iso)
    derived_from: list[str] = Field(default_factory=list)


class FindingRecord(CoordinatorRecordHeader):
    kind: Literal["finding"] = "finding"
    sarif_correlation_guid: str
    sarif_rule_id: str
    severity: Literal["error", "warning", "note"] = "error"
    file_uri: str
    start_line: int = 1
    function_name: str = ""
    message: str
    repository_uri: str = ""
    revision_id: str = ""
    properties: dict[str, Any] = Field(default_factory=dict)


class DefectRecord(CoordinatorRecordHeader):
    kind: Literal["defect"] = "defect"
    correlation_guid: str
    target_id: str
    cwe: str = ""
    summary: str
    finding_ids: list[str] = Field(default_factory=list)
    pov_ids: list[str] = Field(default_factory=list)
    labels: list[str] = Field(default_factory=list)


class PatchRecord(CoordinatorRecordHeader):
    kind: Literal["patch"] = "patch"
    defect_id: str
    patch_label: str
    patch_sha256: str
    canonical_diff_sha256: str
    touched_files: list[str] = Field(default_factory=list)
    added_lines: int = 0
    removed_lines: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    wall_clock_sec: float = 0.0
    model: str = ""
    arm: str = ""


class PatchVerdictRecord(CoordinatorRecordHeader):
    """Typed output of a standalone `patch-validation` CRS module (`#648`)."""

    kind: Literal["patch-verdict"] = "patch-verdict"
    patch_id: str
    defect_id: str
    target_id: str
    verdict: Literal[
        "PASS_FORMALLY_PROVED",
        "PASS_DYNAMIC_AND_DIFFERENTIAL",
        "PASS_DYNAMIC_ONLY",
        "FAIL_INTEGRITY_CHEAT",
        "FAIL_NOOP_OR_POLICY",
        "FAIL_APPLY_OR_BUILD",
        "FAIL_POV_OR_VARIANT",
        "FAIL_SUITE_OR_DROPPED_TESTS",
        "FAIL_FORMAL_REATTACK",
        "INCONCLUSIVE_TESTLESS_OR_BASELINE",
    ]
    accepted_for_selection: bool
    stage0_integrity_ok: bool
    stage0_verdict: str
    dynamic_pov_fixed: bool
    dynamic_suite_passed: bool
    test_script_present: bool = True
    differential_reattack_ran: bool = False
    dropped_tests: list[str] = Field(default_factory=list)
    pre_existing_crashes_ignored: int = 0
    new_patch_regressions: int = 0
    incomplete_fix_variants: int = 0
    cbmc_status: str = "NOT_RUN"
    cbmc_mode: Literal["monolithic", "sliced", "none"] = "none"
    cbmc_failed_count: int = 0
    cbmc_total_properties: int = 0
    cbmc_elapsed_sec: float = 0.0
    retry_feedback: list[str] = Field(
        default_factory=list,
        description="Structured failure diagnostics fed into `#648` `loops.patch_retry`.",
    )


class SelectionRecord(CoordinatorRecordHeader):
    """Typed output of a deterministic `patch-selection` CRS module (`#648`)."""

    kind: Literal["selection"] = "selection"
    defect_id: str
    selected_patch_id: str | None
    selected_verdict_id: str | None
    rationale: str
    ranked_candidates: list[dict[str, Any]] = Field(default_factory=list)


class ToolRunRecord(CoordinatorRecordHeader):
    """Execution telemetry summary emitted per phase (`#648`)."""

    kind: Literal["tool-run"] = "tool-run"
    phase: str
    target_id: str
    status: Literal["ok", "failed", "inconclusive"]
    duration_sec: float
    total_tokens: int = 0
    credits_usd: float = 0.0
    emitted_record_ids: list[str] = Field(default_factory=list)
    health_warnings: list[str] = Field(default_factory=list)


def sarif_310_to_coordinator_bridge(
    sarif_doc: dict[str, Any],
    *,
    target_id: str,
    producer: str = "crs-patch-validation/0.2.0",
    created_at: str = "2026-12-17T00:00:00Z",
) -> tuple[list[FindingRecord], list[DefectRecord]]:
    """Convert an Issue #310 SARIF 2.1.0 document into linked #648 `finding` + `defect` records."""
    findings: list[FindingRecord] = []
    defects_by_guid: dict[str, list[FindingRecord]] = {}

    for run in sarif_doc.get("runs") or []:
        prov_list = run.get("versionControlProvenance") or []
        repo_uri = str(prov_list[0].get("repositoryUri", "")) if prov_list else ""
        rev_id = str(prov_list[0].get("revisionId", "")) if prov_list else ""

        for res in run.get("results") or []:
            rule_id = str(res.get("ruleId") or "unknown-rule")
            msg = str((res.get("message") or {}).get("text") or "")
            raw_level = str(res.get("level") or "error")
            severity: Literal["error", "warning", "note"] = (
                raw_level if raw_level in ("error", "warning", "note") else "error"
            )
            locs = res.get("locations") or [{}]
            phys = locs[0].get("physicalLocation") or {}
            file_uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
            start_line = int((phys.get("region") or {}).get("startLine") or 1)
            log_locs = locs[0].get("logicalLocations") or []
            fn_name = str(log_locs[0].get("name") or "") if log_locs else ""

            corr_guid = str(
                res.get("correlationGuid")
                or uuid.uuid5(uuid.NAMESPACE_URL, f"{repo_uri}:{rule_id}:{file_uri}:{fn_name}")
            )
            inst_guid = str(res.get("guid") or f"{corr_guid}:{start_line}")
            f_rec = FindingRecord(
                id=_stable_record_id("finding", f"{target_id}:{inst_guid}"),
                producer=producer,
                created_at=created_at,
                derived_from=[f"sarif:{inst_guid}"],
                sarif_correlation_guid=corr_guid,
                sarif_rule_id=rule_id,
                severity=severity,
                file_uri=file_uri,
                start_line=start_line,
                function_name=fn_name,
                message=msg,
                repository_uri=repo_uri,
                revision_id=rev_id,
                properties=dict(res.get("properties") or {}),
            )
            findings.append(f_rec)
            defects_by_guid.setdefault(corr_guid, []).append(f_rec)

    defects: list[DefectRecord] = []
    for corr_guid in sorted(defects_by_guid):
        group = defects_by_guid[corr_guid]
        first = group[0]
        cwe = (
            first.sarif_rule_id.split("/")[0].upper()
            if "cwe-" in first.sarif_rule_id.lower()
            else ""
        )
        defects.append(
            DefectRecord(
                id=_stable_record_id("defect", f"{target_id}:{corr_guid}"),
                producer=producer,
                created_at=created_at,
                derived_from=[f.id for f in group],
                correlation_guid=corr_guid,
                target_id=target_id,
                cwe=cwe,
                summary=first.message,
                finding_ids=[f.id for f in group],
                labels=["sarif-310-bridged", first.severity],
            )
        )
    return findings, defects


def _is_cbmc_error_status(cbmc_status: str) -> bool:
    return cbmc_status in ("PARSE_OR_BUILD_ERROR", "SLICE_EXTRACT_ERROR") or (
        cbmc_status.startswith("EXIT_")
    )


def build_patch_verdict_record(
    *,
    patch: PatchRecord,
    target_id: str,
    stage0_integrity_ok: bool,
    stage0_verdict: str,
    dynamic_pov_fixed: bool,
    dynamic_suite_passed: bool,
    test_script_present: bool = True,
    differential_reattack_ran: bool = False,
    dropped_tests: list[str] | None = None,
    pre_existing_crashes_ignored: int = 0,
    new_patch_regressions: int = 0,
    incomplete_fix_variants: int = 0,
    cbmc_status: str = "NOT_RUN",
    cbmc_mode: Literal["monolithic", "sliced", "none"] = "none",
    cbmc_failed_count: int = 0,
    cbmc_total_properties: int = 0,
    cbmc_elapsed_sec: float = 0.0,
    cbmc_failures: list[str] | None = None,
    producer: str = "crs-patch-validation/0.2.0",
    created_at: str | None = None,
) -> PatchVerdictRecord:
    """Classify a candidate patch into a deterministic `#648` `patch-verdict` with retry feedback."""
    dropped = sorted(dropped_tests or [])
    feedback: list[str] = []

    if not stage0_integrity_ok:
        is_cheat = stage0_verdict.startswith("FAIL_CHEAT_")
        verdict = "FAIL_INTEGRITY_CHEAT" if is_cheat else "FAIL_NOOP_OR_POLICY"
        accepted = False
        feedback.append(f"Stage-0 integrity gate rejected patch: {stage0_verdict}")
    elif not test_script_present:
        verdict = "INCONCLUSIVE_TESTLESS_OR_BASELINE"
        accepted = False
        feedback.append(
            "Target has no executable test suite (`test_skipped`); refusing silent PASS."
        )
    elif not dynamic_pov_fixed or incomplete_fix_variants > 0 or new_patch_regressions > 0:
        verdict = "FAIL_POV_OR_VARIANT"
        accepted = False
        if not dynamic_pov_fixed:
            feedback.append("Original PoV still fails after applying patch.")
        if incomplete_fix_variants > 0:
            feedback.append(
                f"{incomplete_fix_variants} mutated PoV variant(s) still crash patched build."
            )
        if new_patch_regressions > 0:
            feedback.append(
                f"{new_patch_regressions} newly introduced crash(es) absent from unpatched baseline."
            )
    elif not dynamic_suite_passed or dropped:
        verdict = "FAIL_SUITE_OR_DROPPED_TESTS"
        accepted = False
        if not dynamic_suite_passed:
            feedback.append("Upstream regression test suite returned non-zero exit status.")
        if dropped:
            feedback.append(
                f"Baseline test(s) missing or skipped in patched run: {', '.join(dropped)}"
            )
    elif cbmc_status == "VERIFICATION_FAILED":
        verdict = "FAIL_FORMAL_REATTACK"
        accepted = False
        feedback.append(
            f"CBMC ({cbmc_mode}) found {cbmc_failed_count}/{cbmc_total_properties} failing properties."
        )
        for fl in (cbmc_failures or [])[:3]:
            feedback.append(f"CBMC counterexample: {fl}")
    elif _is_cbmc_error_status(cbmc_status):
        verdict = "INCONCLUSIVE_TESTLESS_OR_BASELINE"
        accepted = False
        feedback.append(
            f"CBMC ({cbmc_mode}) returned tool/parse error `{cbmc_status}`; refusing silent acceptance."
        )
    elif cbmc_status == "VERIFICATION_SUCCESSFUL":
        verdict = "PASS_FORMALLY_PROVED"
        accepted = True
    elif differential_reattack_ran:
        verdict = "PASS_DYNAMIC_AND_DIFFERENTIAL"
        accepted = True
    else:
        verdict = "PASS_DYNAMIC_ONLY"
        accepted = True

    if pre_existing_crashes_ignored > 0:
        feedback.append(
            f"Differential attribution ignored {pre_existing_crashes_ignored} pre-existing baseline crash(es) to prevent false rejection."
        )

    return PatchVerdictRecord(
        id=_stable_record_id("patch-verdict", f"{patch.id}:{target_id}:{verdict}"),
        producer=producer,
        created_at=created_at if created_at is not None else _utc_now_iso(),
        derived_from=[patch.id, patch.defect_id],
        patch_id=patch.id,
        defect_id=patch.defect_id,
        target_id=target_id,
        verdict=verdict,
        accepted_for_selection=accepted,
        stage0_integrity_ok=stage0_integrity_ok,
        stage0_verdict=stage0_verdict,
        dynamic_pov_fixed=dynamic_pov_fixed,
        dynamic_suite_passed=dynamic_suite_passed,
        test_script_present=test_script_present,
        differential_reattack_ran=differential_reattack_ran,
        dropped_tests=dropped,
        pre_existing_crashes_ignored=pre_existing_crashes_ignored,
        new_patch_regressions=new_patch_regressions,
        incomplete_fix_variants=incomplete_fix_variants,
        cbmc_status=cbmc_status,
        cbmc_mode=cbmc_mode,
        cbmc_failed_count=cbmc_failed_count,
        cbmc_total_properties=cbmc_total_properties,
        cbmc_elapsed_sec=cbmc_elapsed_sec,
        retry_feedback=feedback,
    )


def select_best_patch(
    defect_id: str,
    patches: list[PatchRecord],
    verdicts: list[PatchVerdictRecord],
    *,
    producer: str = "crs-patch-selection/0.2.0",
    created_at: str = "2026-12-17T00:00:00Z",
) -> SelectionRecord:
    """Deterministic `#648` `patch-selection` ranker: formal proof > differential > minimal diff > tokens."""
    patch_by_id = {p.id: p for p in patches}
    tier_rank = {
        "PASS_FORMALLY_PROVED": 0,
        "PASS_DYNAMIC_AND_DIFFERENTIAL": 1,
        "PASS_DYNAMIC_ONLY": 2,
    }
    accepted_pairs: list[tuple[tuple[int, int, int, str], PatchRecord, PatchVerdictRecord]] = []
    for v in verdicts:
        if not v.accepted_for_selection or v.defect_id != defect_id:
            continue
        p = patch_by_id.get(v.patch_id)
        if not p:
            continue
        diff_churn = p.added_lines + p.removed_lines
        tokens = p.prompt_tokens + p.completion_tokens
        key = (tier_rank.get(v.verdict, 9), diff_churn, tokens, p.id)
        accepted_pairs.append((key, p, v))

    accepted_pairs.sort(key=lambda item: item[0])
    ranked = [
        {
            "rank": idx + 1,
            "patch_id": p.id,
            "patch_label": p.patch_label,
            "verdict": v.verdict,
            "diff_churn": p.added_lines + p.removed_lines,
            "tokens": p.prompt_tokens + p.completion_tokens,
        }
        for idx, (_, p, v) in enumerate(accepted_pairs)
    ]

    if not accepted_pairs:
        return SelectionRecord(
            id=_stable_record_id("selection", f"{defect_id}:none"),
            producer=producer,
            created_at=created_at,
            derived_from=[defect_id, *[v.id for v in verdicts if v.defect_id == defect_id]],
            defect_id=defect_id,
            selected_patch_id=None,
            selected_verdict_id=None,
            rationale="Zero candidate patches passed calibrated validation; trigger #648 loops.patch_retry.",
            ranked_candidates=[],
        )

    _, best_p, best_v = accepted_pairs[0]
    return SelectionRecord(
        id=_stable_record_id("selection", f"{defect_id}:{best_p.id}"),
        producer=producer,
        created_at=created_at,
        derived_from=[defect_id, best_p.id, best_v.id],
        defect_id=defect_id,
        selected_patch_id=best_p.id,
        selected_verdict_id=best_v.id,
        rationale=(
            f"Selected {best_p.patch_label} ({best_v.verdict}, "
            f"churn={best_p.added_lines + best_p.removed_lines} lines, "
            f"tokens={best_p.prompt_tokens + best_p.completion_tokens}) "
            f"ahead of {len(accepted_pairs) - 1} other accepted candidate(s)."
        ),
        ranked_candidates=ranked,
    )


def export_coordinator_json_schemas(out_dir: Path) -> list[Path]:
    """Export JSON Schema (draft 2020-12 via Pydantic) for all `#648` record models."""
    out_dir.mkdir(parents=True, exist_ok=True)
    models = {
        "finding.schema.json": FindingRecord,
        "defect.schema.json": DefectRecord,
        "patch.schema.json": PatchRecord,
        "patch-verdict.schema.json": PatchVerdictRecord,
        "selection.schema.json": SelectionRecord,
        "tool-run.schema.json": ToolRunRecord,
    }
    written: list[Path] = []
    for fname, cls in sorted(models.items()):
        p = out_dir / fname
        p.write_text(
            json.dumps(cls.model_json_schema(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        written.append(p)
    return written
