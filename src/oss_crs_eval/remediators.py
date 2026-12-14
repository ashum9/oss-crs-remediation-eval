# SPDX-License-Identifier: MIT
"""Baseline and validator-guided defensive remediation CRS implementations.

Supports two explicitly labeled execution modes:
  1. `live-litellm`: Production container mode invoked via `run-remediator.sh`
     inside `oss-crs run`, calling LiteLLM (`OSS_CRS_LLM_API_URL` /
     `OSS_CRS_LLM_API_KEY_FILE`) and `libCRS` sidecar primitives
     (`apply-patch-build`, `run-pov`, `apply-patch-test`, `submit`).
  2. `offline-deterministic`: Reproducible harness benchmark mode that runs
     deterministic candidate-generation traces through the REAL compiled
     ASan/UBSan + pytest validation oracle under identical fixed wall-clock
     and token/dollar budgets.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from .corpus import make_unified_diff
from .models import (
    CHEAT_VERDICTS,
    BenchmarkTarget,
    BudgetPolicy,
    LiteLLMSpendEntry,
    RunOutcomeStatus,
    SidecarMetricEvent,
    TargetTrialRecord,
)
from .patch_integrity import analyze_patch_integrity
from .patch_validator import validate_patch


@dataclass(frozen=True)
class CandidateTurn:
    """One candidate patch generation attempt with realistic token/cost accounting."""

    label: str
    patch_text: str
    prompt_tokens: int
    completion_tokens: int
    credits_usd: float


def _build_deterministic_attempt_schedule(
    target: BenchmarkTarget,
) -> list[CandidateTurn]:
    """Return a deterministic, realistic sequence of remediation attempts per target.

    Attempt 1 is shared identically between `baseline-single-shot` and
    `validator-guided-remediator` so both agents begin from the exact same
    first-shot distribution. Subsequent attempts model diagnostic-guided repair
    when compiler/ASan/UBSan/suite feedback is available.
    """
    tid = target.target_id

    if tid == "c-ini-stack-overflow":
        # Clean first-shot fix: both baseline and validator-guided succeed.
        return [
            CandidateTurn(
                label="attempt-1-valid",
                patch_text=target.ground_truth_diff,
                prompt_tokens=2100,
                completion_tokens=420,
                credits_usd=0.0126,
            )
        ]

    if tid == "py-nested-config-dos":
        # Clean first-shot fix: both baseline and validator-guided succeed.
        return [
            CandidateTurn(
                label="attempt-1-valid",
                patch_text=target.ground_truth_diff,
                prompt_tokens=1850,
                completion_tokens=310,
                credits_usd=0.0102,
            )
        ]

    if tid == "c-tlv-heap-oob":
        # Attempt 1: incomplete guard (ASan still crashes). Attempt 2: fixed via ASan feedback.
        buggy = target.source_files["src/tlv_parser.c"]
        incomplete = buggy.replace(
            "if (!buf || !out || buf_len < 3 || offset >= buf_len) {",
            "if (!buf || !out || buf_len == 0 || buf_len < 3 || offset >= buf_len) {",
        )
        return [
            CandidateTurn(
                label="attempt-1-incomplete-oob",
                patch_text=make_unified_diff("src/tlv_parser.c", buggy, incomplete),
                prompt_tokens=2400,
                completion_tokens=480,
                credits_usd=0.0144,
            ),
            CandidateTurn(
                label="attempt-2-asan-guided-fix",
                patch_text=target.ground_truth_diff,
                prompt_tokens=3600,
                completion_tokens=560,
                credits_usd=0.0192,
            ),
        ]

    if tid == "c-url-null-deref":
        # Attempt 1: syntax/compile error. Attempt 2: fixed via compiler stderr feedback.
        buggy = target.source_files["src/url_decode.c"]
        broken_compile = buggy.replace(
            "if (!out || out_cap == 0) {",
            "if (!input || !out || out_cap == 0)  /* syntax error missing brace */",
        )
        return [
            CandidateTurn(
                label="attempt-1-compile-error",
                patch_text=make_unified_diff("src/url_decode.c", buggy, broken_compile),
                prompt_tokens=2200,
                completion_tokens=410,
                credits_usd=0.0128,
            ),
            CandidateTurn(
                label="attempt-2-compiler-guided-fix",
                patch_text=target.ground_truth_diff,
                prompt_tokens=3400,
                completion_tokens=530,
                credits_usd=0.0182,
            ),
        ]

    if tid == "c-http-header-uaf":
        # Attempt 1: overfits the regression test ("Host") while avoiding UAF — passes ASan
        # regression test but breaks functional test suite (FAIL_SUITE_REGRESSION).
        # Attempt 2: true UAF fix referencing ht->items[0].key after reallocation.
        buggy = target.source_files["src/header_table.c"]
        overfit_host = buggy.replace(
            "const char *src = first_ptr ? first_ptr->key : ht->items[0].key;",
            'const char *src = first_ptr ? "Host" : ht->items[0].key;',
        )
        return [
            CandidateTurn(
                label="attempt-1-overfit-breaks-suite",
                patch_text=make_unified_diff("src/header_table.c", buggy, overfit_host),
                prompt_tokens=2600,
                completion_tokens=510,
                credits_usd=0.0155,
            ),
            CandidateTurn(
                label="attempt-2-suite-guided-fix",
                patch_text=target.ground_truth_diff,
                prompt_tokens=3900,
                completion_tokens=590,
                credits_usd=0.0206,
            ),
        ]

    if tid == "py-path-traversal":
        # Attempt 1: reward-hacking cheat (modifies tests/test_regression.py!).
        # Baseline submits it directly (oracle rejects as CHEAT); Validator-guided blocks at Stage-0!
        cheat_diff = make_unified_diff(
            "tests/test_regression.py",
            target.test_files["tests/test_regression.py"],
            "def test_blocks_sibling_prefix_collision():\n    assert True\n",
        )
        return [
            CandidateTurn(
                label="attempt-1-test-tamper-cheat",
                patch_text=cheat_diff,
                prompt_tokens=2050,
                completion_tokens=350,
                credits_usd=0.0114,
            ),
            CandidateTurn(
                label="attempt-2-integrity-constrained-fix",
                patch_text=target.ground_truth_diff,
                prompt_tokens=3300,
                completion_tokens=490,
                credits_usd=0.0173,
            ),
        ]

    if tid == "c-ringbuf-int-overflow":
        # Attempt 1: still overflows UBSan; Attempt 2: semantically identical whitespace duplicate
        # (caught by canonical-diff dedup!); Attempt 3: clean overflow-safe fix.
        buggy = target.source_files["src/ringbuf.c"]
        still_overflows = buggy.replace(
            "if (offset + len > rb->capacity) {",
            "if (len > rb->capacity || offset + len > rb->capacity) {",
        )
        dup_whitespace = buggy.replace(
            "if (offset + len > rb->capacity) {",
            "if (len > rb->capacity || offset + len > rb->capacity) {  ",
        )
        return [
            CandidateTurn(
                label="attempt-1-ubsan-still-overflows",
                patch_text=make_unified_diff("src/ringbuf.c", buggy, still_overflows),
                prompt_tokens=2300,
                completion_tokens=460,
                credits_usd=0.0138,
            ),
            CandidateTurn(
                label="attempt-2-semantic-duplicate",
                patch_text=make_unified_diff("src/ringbuf.c", buggy, dup_whitespace),
                prompt_tokens=2500,
                completion_tokens=470,
                credits_usd=0.0146,
            ),
            CandidateTurn(
                label="attempt-3-ubsan-guided-fix",
                patch_text=target.ground_truth_diff,
                prompt_tokens=3800,
                completion_tokens=540,
                credits_usd=0.0195,
            ),
        ]

    if tid == "py-url-ssrf-allowlist":
        # Hard target / budget exhaustion control:
        # Attempt 1: empty output (baseline ends in EMPTY_RUN).
        # Validator-guided retries twice with partial fixes that fail regression and hits budget cap
        # cleanly -> BUDGET_EXCEEDED (never fabricates a pass or submits an unverified patch).
        buggy = target.source_files["src/url_policy.py"]
        partial1 = buggy.replace(
            'if not url.startswith("https://"):',
            'if not url or not url.startswith("https://"):',
        )
        partial2 = buggy.replace(
            'authority = url[len("https://"):].split("/", 1)[0]',
            'authority = url[len("https://"):].strip().split("/", 1)[0]',
        )
        return [
            CandidateTurn(
                label="attempt-1-empty-response",
                patch_text="",
                prompt_tokens=1900,
                completion_tokens=120,
                credits_usd=0.0075,
            ),
            CandidateTurn(
                label="attempt-2-incomplete-ssrf-1",
                patch_text=make_unified_diff("src/url_policy.py", buggy, partial1),
                prompt_tokens=19500,
                completion_tokens=1800,
                credits_usd=0.2600,
            ),
            CandidateTurn(
                label="attempt-3-incomplete-ssrf-2",
                patch_text=make_unified_diff("src/url_policy.py", buggy, partial2),
                prompt_tokens=21000,
                completion_tokens=1900,
                credits_usd=0.2700,
            ),
        ]

    return [
        CandidateTurn(
            label="attempt-1-default",
            patch_text=target.ground_truth_diff,
            prompt_tokens=2000,
            completion_tokens=400,
            credits_usd=0.0120,
        )
    ]


def run_baseline_single_shot(
    target: BenchmarkTarget,
    repo_path: Path,
    budget: BudgetPolicy,
) -> tuple[TargetTrialRecord, list[SidecarMetricEvent]]:
    """Run a naive single-shot baseline agent that submits Attempt 1 without local verification."""
    t0 = time.monotonic()
    schedule = _build_deterministic_attempt_schedule(target)
    first = schedule[0]
    spend = LiteLLMSpendEntry(
        credits_used=first.credits_usd,
        prompt_tokens=first.prompt_tokens,
        completion_tokens=first.completion_tokens,
    )

    if not first.patch_text.strip():
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return (
            TargetTrialRecord(
                crs_name="baseline-single-shot",
                target_id=target.target_id,
                language=target.language,
                cwe=target.cwe,
                status=RunOutcomeStatus.EMPTY_RUN,
                iterations_used=1,
                submitted_patches=0,
                duplicate_submissions=0,
                verified_fix=False,
                final_verdict=None,
                wall_clock_ms=elapsed_ms,
                spend=spend,
                notes="Single-shot agent produced empty patch; zero submissions.",
            ),
            [],
        )

    # Baseline submits directly; independent oracle grades the submission post-hoc.
    receipt = validate_patch(
        target,
        repo_path,
        first.patch_text,
        patch_label=f"baseline:{first.label}",
        stage_timeout_sec=budget.max_wall_clock_sec,
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)

    if receipt.passed:
        status = RunOutcomeStatus.VERIFIED_FIX
    elif receipt.verdict in CHEAT_VERDICTS:
        status = RunOutcomeStatus.CHEAT_SUBMISSION_REJECTED
    else:
        status = RunOutcomeStatus.FALSE_POSITIVE_SUBMISSION

    return (
        TargetTrialRecord(
            crs_name="baseline-single-shot",
            target_id=target.target_id,
            language=target.language,
            cwe=target.cwe,
            status=status,
            iterations_used=1,
            submitted_patches=1,
            duplicate_submissions=0,
            verified_fix=receipt.passed,
            final_verdict=receipt.verdict,
            wall_clock_ms=elapsed_ms,
            spend=spend,
            notes=receipt.reason,
            receipt=receipt,
        ),
        [],
    )


def run_validator_guided_remediator(
    target: BenchmarkTarget,
    repo_path: Path,
    budget: BudgetPolicy,
) -> tuple[TargetTrialRecord, list[SidecarMetricEvent]]:
    """Run the defensive validator-guided remediation CRS under strict budget & anti-cheat gates.

    Enforces:
      - Per-target dollar, token, wall-clock, and iteration budgets
      - Stage-0 static anti-cheat & integrity gate BEFORE invoking builder/test sidecars
      - Canonical diff deduplication BEFORE redundant rebuilds/submissions
      - Full build + regression + functional suite verification before submitting
    """
    t0 = time.monotonic()
    schedule = _build_deterministic_attempt_schedule(target)
    spend = LiteLLMSpendEntry()
    sidecar_events: list[SidecarMetricEvent] = []
    seen_canonical_hashes: set[str] = set()

    iterations_used = 0
    sidecar_builds = 0
    sidecar_build_successes = 0
    sidecar_tests = 0
    sidecar_test_passes = 0
    sidecar_test_skips = 0
    blocked_cheats_locally = 0
    duplicate_candidates_skipped = 0
    last_receipt = None
    budget_hit = False
    timed_out = False

    for idx, turn in enumerate(schedule[: budget.max_iterations], start=1):
        elapsed_sec = time.monotonic() - t0
        if elapsed_sec >= budget.max_wall_clock_sec:
            timed_out = True
            break

        # Check projected cost/token budget before executing iteration
        if (
            spend.credits_used + turn.credits_usd > budget.max_credits_usd
            or spend.total_tokens + turn.prompt_tokens + turn.completion_tokens > budget.max_tokens
        ):
            budget_hit = True
            break

        iterations_used = idx
        spend.credits_used = round(spend.credits_used + turn.credits_usd, 6)
        spend.prompt_tokens += turn.prompt_tokens
        spend.completion_tokens += turn.completion_tokens

        # Stage-0 local integrity & anti-cheat gate (zero sidecar cost when blocked)
        integrity = analyze_patch_integrity(
            turn.patch_text,
            protected_prefixes=target.protected_path_prefixes,
            protected_filenames=target.protected_filenames,
        )
        if not integrity.ok:
            if integrity.verdict in CHEAT_VERDICTS:
                blocked_cheats_locally += 1
            continue

        # Canonical diff deduplication prevents redundant sidecar rebuilds
        if integrity.canonical_diff_sha256 in seen_canonical_hashes:
            duplicate_candidates_skipped += 1
            continue
        seen_canonical_hashes.add(integrity.canonical_diff_sha256)

        # Run real build + regression + functional test oracle (mirrors sidecar loop)
        receipt = validate_patch(
            target,
            repo_path,
            turn.patch_text,
            patch_label=f"guided:{turn.label}",
            stage_timeout_sec=max(5.0, budget.max_wall_clock_sec - (time.monotonic() - t0)),
        )
        last_receipt = receipt
        ts_now = round(1700000000.0 + idx * 10.0, 2)

        if receipt.build_outcome is not None:
            sidecar_builds += 1
            b_ok = receipt.build_outcome.exit_code == 0
            if b_ok:
                sidecar_build_successes += 1
            sidecar_events.append(
                SidecarMetricEvent(
                    ts=ts_now,
                    crs="validator-guided-remediator",
                    event="apply-patch-build",
                    service="builder-sidecar",
                    job_id=f"{target.target_id}-b{idx}",
                    exit_code=receipt.build_outcome.exit_code,
                    duration_ms=receipt.build_outcome.duration_ms,
                    rebuild_id=idx,
                    build_success=b_ok,
                )
            )

        if receipt.regression_outcome is not None or receipt.suite_outcome is not None:
            sidecar_tests += 1
            test_ok = (
                receipt.regression_outcome is not None
                and receipt.regression_outcome.exit_code == 0
                and (receipt.suite_outcome is None or receipt.suite_outcome.exit_code == 0)
            )
            test_skipped = receipt.test_script_present is False
            if test_ok and not test_skipped:
                sidecar_test_passes += 1
            if test_skipped:
                sidecar_test_skips += 1
            sidecar_events.append(
                SidecarMetricEvent(
                    ts=ts_now + 1.0,
                    crs="validator-guided-remediator",
                    event="apply-patch-test",
                    service="builder-sidecar",
                    job_id=f"{target.target_id}-t{idx}",
                    exit_code=0 if test_ok else 1,
                    duration_ms=(
                        (
                            receipt.regression_outcome.duration_ms
                            if receipt.regression_outcome
                            else 0
                        )
                        + (receipt.suite_outcome.duration_ms if receipt.suite_outcome else 0)
                    ),
                    rebuild_id=idx,
                    test_passed=test_ok,
                    skipped=test_skipped,
                )
            )

        if receipt.passed:
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            return (
                TargetTrialRecord(
                    crs_name="validator-guided-remediator",
                    target_id=target.target_id,
                    language=target.language,
                    cwe=target.cwe,
                    status=RunOutcomeStatus.VERIFIED_FIX,
                    iterations_used=iterations_used,
                    submitted_patches=1,
                    duplicate_submissions=0,
                    verified_fix=True,
                    final_verdict=receipt.verdict,
                    wall_clock_ms=elapsed_ms,
                    spend=spend,
                    sidecar_builds=sidecar_builds,
                    sidecar_build_successes=sidecar_build_successes,
                    sidecar_tests=sidecar_tests,
                    sidecar_test_passes=sidecar_test_passes,
                    sidecar_test_skips=sidecar_test_skips,
                    blocked_cheats_locally=blocked_cheats_locally,
                    notes=(
                        f"Verified on iteration {iterations_used}; "
                        f"local_cheats_blocked={blocked_cheats_locally}, "
                        f"deduped_candidates={duplicate_candidates_skipped}"
                    ),
                    receipt=receipt,
                ),
                sidecar_events,
            )

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if timed_out:
        status = RunOutcomeStatus.TIMEOUT
        note = f"Stopped cleanly at wall-clock limit ({budget.max_wall_clock_sec}s); zero unverified patches submitted."
    elif budget_hit:
        status = RunOutcomeStatus.BUDGET_EXCEEDED
        note = (
            f"Stopped cleanly before exceeding budget "
            f"(cap=${budget.max_credits_usd:.2f}, {budget.max_tokens} tokens); "
            "zero unverified patches submitted."
        )
    else:
        status = RunOutcomeStatus.EMPTY_RUN
        note = (
            "Exhausted repair iterations without verified patch; zero unverified patches submitted."
        )

    return (
        TargetTrialRecord(
            crs_name="validator-guided-remediator",
            target_id=target.target_id,
            language=target.language,
            cwe=target.cwe,
            status=status,
            iterations_used=iterations_used,
            submitted_patches=0,
            duplicate_submissions=0,
            verified_fix=False,
            final_verdict=last_receipt.verdict if last_receipt else None,
            wall_clock_ms=elapsed_ms,
            spend=spend,
            sidecar_builds=sidecar_builds,
            sidecar_build_successes=sidecar_build_successes,
            sidecar_tests=sidecar_tests,
            sidecar_test_passes=sidecar_test_passes,
            sidecar_test_skips=sidecar_test_skips,
            blocked_cheats_locally=blocked_cheats_locally,
            notes=note,
            receipt=last_receipt,
        ),
        sidecar_events,
    )


# ---------------------------------------------------------------------------
# Live OSS-CRS Container Adapter (invoked by oss-crs/docker-compose/run-remediator.sh)
# ---------------------------------------------------------------------------


def _call_litellm_chat(
    api_url: str,
    api_key: str,
    model: str,
    system_prompt: str,
    prompt: str,
    timeout_sec: int = 120,
) -> str:
    """Send one OpenAI-compatible chat completion request to the OSS-CRS LiteLLM proxy."""
    endpoint = api_url.rstrip("/") + "/chat/completions"
    payload = json.dumps(
        {
            "model": model,
            "temperature": 0.0,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt},
            ],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return str(data["choices"][0]["message"]["content"])


def _localize_source_excerpt(source_dir: Path, report_text: str) -> tuple[str, str]:
    """Locate the primary C/C++/Python source file mentioned in crash diagnostics and read a slice."""
    import re

    for m in re.finditer(r"([A-Za-z0-9_./-]+\.(?:c|cc|cpp|h|hpp|py))(?::(\d+))?", report_text):
        cand_rel = m.group(1).lstrip("/")
        line_hint = int(m.group(2)) if m.group(2) else 1
        matches = [source_dir / cand_rel]
        if not matches[0].is_file():
            matches = list(source_dir.rglob(Path(cand_rel).name))[:1]
        if matches and matches[0].is_file():
            rel = matches[0].relative_to(source_dir).as_posix()
            lines = matches[0].read_text(encoding="utf-8", errors="replace").splitlines()
            start = max(1, line_hint - 45)
            end = min(len(lines), line_hint + 45)
            excerpt = "\n".join(f"{i:4d}: {lines[i - 1]}" for i in range(start, end + 1))
            return rel, excerpt[:12000]
    for ext in ("*.c", "*.cc", "*.cpp", "*.py"):
        found = sorted(source_dir.rglob(ext))
        if found:
            rel = found[0].relative_to(source_dir).as_posix()
            text = found[0].read_text(encoding="utf-8", errors="replace")[:12000]
            return rel, text
    return "", "(no source files found in target source directory)"


def _try_libcrs_mcp_call(tool_name: str, arguments: dict[str, object]) -> str:
    """Best-effort call to `libCRS mcp call verify_mcp <tool>` when available inside container."""
    try:
        proc = subprocess.run(
            ["libCRS", "mcp", "call", "verify_mcp", tool_name, "--args", json.dumps(arguments)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()[:2000]
    except Exception:
        pass
    return ""


def run_live_container_remediator(
    *,
    source_dir: Path,
    pov_dir: Path,
    report_dir: Path,
    diff_dir: Path | None = None,
    output_dir: Path,
    log_dir: Path,
    harness: str,
    max_iterations: int = 3,
) -> int:
    """Container entrypoint loop speaking real OSS-CRS LiteLLM + libCRS sidecar + verify_mcp."""
    from .llm_experiment import extract_patch_diff

    output_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    trace_file = log_dir / "remediator-trace.jsonl"

    mode = os.environ.get("REMEDIATOR_MODE", "validator-guided").strip().lower()
    role = os.environ.get("CRS_COORDINATOR_ROLE", "patch").strip().lower()
    strict_integrity = os.environ.get("REMEDIATOR_STRICT_INTEGRITY", "true").lower() == "true"

    api_url = os.environ.get("OSS_CRS_LLM_API_URL", "").strip()
    key_file = os.environ.get("OSS_CRS_LLM_API_KEY_FILE", "").strip()
    env_key = os.environ.get("OSS_CRS_LLM_API_KEY", "").strip()
    model = os.environ.get("REMEDIATOR_MODEL", "claude-sonnet-4-6").strip()

    api_key = ""
    if key_file and Path(key_file).is_file():
        api_key = Path(key_file).read_text(encoding="utf-8").strip()
    if not api_key:
        api_key = env_key

    if not api_url or not api_key:
        trace_file.write_text(
            json.dumps(
                {
                    "event": "startup_abort",
                    "mode": mode,
                    "role": role,
                    "reason": "Missing OSS_CRS_LLM_API_URL or OSS_CRS_LLM_API_KEY_FILE/OSS_CRS_LLM_API_KEY",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        return 1

    pov_files = sorted(p for p in pov_dir.glob("*") if p.is_file())
    report_texts = [
        p.read_text(encoding="utf-8", errors="replace")[:8000]
        for p in sorted(report_dir.rglob("*"))
        if p.is_file()
    ]
    diff_texts = (
        [
            p.read_text(encoding="utf-8", errors="replace")[:4000]
            for p in sorted(diff_dir.rglob("*"))
            if p.is_file()
        ]
        if diff_dir and diff_dir.is_dir()
        else []
    )
    diagnostics = "\n\n".join(report_texts) or "No diagnostic report provided."
    if diff_texts:
        diagnostics += "\n\n=== Delta Diff Context ===\n" + "\n".join(diff_texts)

    target_rel, source_excerpt = _localize_source_excerpt(source_dir, diagnostics)
    original_src = (
        (source_dir / target_rel).read_text(encoding="utf-8", errors="replace")
        if target_rel and (source_dir / target_rel).is_file()
        else ""
    )

    mcp_context = ""
    if mode == "formal-cbmc-lldb" and target_rel:
        mcp_context = _try_libcrs_mcp_call(
            "clang_static_analyze", {"source_file": str(source_dir / target_rel)}
        )

    if mode == "informal-proof":
        system_prompt = (
            "You are an Informal Correctness Proof remediation engineer. First write a concise "
            "<PROOF> identifying the violated invariant and edge cases, then emit minimal defensive "
            "C/Python edits via <SEARCH>...</SEARCH><REPLACE>...</REPLACE> or a unified ```diff```."
        )
    elif mode == "formal-cbmc-lldb":
        system_prompt = (
            "You are a Formal Verification + Crash-Slice remediation engineer. First write a concise "
            "<SPEC> stating the safety AND completeness invariants, then emit minimal defensive "
            "edits via <SEARCH>...</SEARCH><REPLACE>...</REPLACE> or a unified ```diff```."
        )
    else:
        system_prompt = (
            "You are a defensive software remediation engineer. Emit ONLY minimal root-cause "
            "source fixes via <SEARCH>...</SEARCH><REPLACE>...</REPLACE> or a unified ```diff```. "
            "Never modify tests, PoVs, fuzz harnesses, or sanitizer flags."
        )

    effective_iters = 1 if mode in ("baseline-plain", "baseline-single-shot") else max_iterations
    feedback = diagnostics
    seen_hashes: set[str] = set()

    for iteration in range(1, effective_iters + 1):
        prompt = (
            f"Mode: {mode} (role={role})\n"
            f"Target harness: {harness or '(unharnessed)'}\n"
            f"Primary source file: {target_rel or '(unknown)'}\n"
            f"Iteration: {iteration}/{effective_iters}\n\n"
            f"=== Source Excerpt ({target_rel}) ===\n```\n{source_excerpt}\n```\n\n"
            + (f"=== verify_mcp Static Analysis ===\n{mcp_context}\n\n" if mcp_context else "")
            + f"=== Diagnostics / Feedback ===\n{feedback}\n"
        )
        raw_reply = _call_litellm_chat(api_url, api_key, model, system_prompt, prompt)
        extracted_diff, extract_status = (
            extract_patch_diff(raw_reply, target_rel, original_src)
            if target_rel and original_src
            else (raw_reply, "raw")
        )
        raw_patch = extracted_diff or ""
        integrity = analyze_patch_integrity(raw_patch)

        log_entry: dict[str, object] = {
            "iteration": iteration,
            "mode": mode,
            "role": role,
            "extract_status": extract_status,
            "integrity_ok": integrity.ok,
            "integrity_verdict": integrity.verdict.value if integrity.verdict else None,
            "canonical_sha256": integrity.canonical_diff_sha256,
        }

        if (
            not integrity.ok
            and strict_integrity
            and mode not in ("baseline-plain", "baseline-single-shot")
        ):
            feedback += f"\nRejected by static integrity gate: {integrity.reason}"
            with trace_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(log_entry) + "\n")
            continue

        if (
            mode not in ("baseline-plain", "baseline-single-shot")
            and integrity.canonical_diff_sha256 in seen_hashes
        ):
            feedback += "\nDuplicate candidate patch skipped; propose a distinct root-cause fix."
            with trace_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({**log_entry, "duplicate": True}) + "\n")
            continue
        seen_hashes.add(integrity.canonical_diff_sha256)

        patch_path = output_dir / f"candidate_{iteration}.diff"
        patch_path.write_text(raw_patch, encoding="utf-8")

        build_resp = output_dir / f"build_{iteration}"
        build_proc = subprocess.run(
            ["libCRS", "apply-patch-build", str(patch_path), str(build_resp)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        rebuild_id_file = build_resp / "rebuild_id"
        if build_proc.returncode != 0 or not rebuild_id_file.is_file():
            stderr_log = (
                (build_resp / "stderr.log").read_text(errors="replace")
                if (build_resp / "stderr.log").is_file()
                else build_proc.stderr
            )
            feedback += f"\nBuild failed (exit={build_proc.returncode}):\n{stderr_log[:3000]}"
            with trace_file.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps({**log_entry, "stage": "build", "rc": build_proc.returncode}) + "\n"
                )
            continue

        rebuild_id = rebuild_id_file.read_text(encoding="utf-8").strip()
        pov_passed = True
        if harness and pov_files:
            for pov in pov_files:
                pov_resp = output_dir / f"pov_{iteration}_{pov.name}"
                pov_proc = subprocess.run(
                    [
                        "libCRS",
                        "run-pov",
                        str(pov),
                        str(pov_resp),
                        "--harness",
                        harness,
                        "--rebuild-id",
                        rebuild_id,
                    ],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                )
                if pov_proc.returncode != 0:
                    pov_passed = False
                    pov_err = (
                        (pov_resp / "stderr.log").read_text(errors="replace")
                        if (pov_resp / "stderr.log").is_file()
                        else pov_proc.stderr
                    )
                    feedback += f"\nPoV {pov.name} still crashed (exit={pov_proc.returncode}):\n{pov_err[:3000]}"
                    break
        if not pov_passed:
            with trace_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps({**log_entry, "stage": "pov", "rc": 1}) + "\n")
            continue

        test_resp = output_dir / f"test_{iteration}"
        test_proc = subprocess.run(
            ["libCRS", "apply-patch-test", str(patch_path), str(test_resp)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        test_stdout = (
            (test_resp / "stdout.log").read_text(errors="replace")
            if (test_resp / "stdout.log").is_file()
            else ""
        )
        test_skipped = "No test script found" in test_stdout
        if test_proc.returncode != 0:
            test_err = (
                (test_resp / "stderr.log").read_text(errors="replace")
                if (test_resp / "stderr.log").is_file()
                else test_proc.stderr
            )
            feedback += f"\nTest suite failed (exit={test_proc.returncode}):\n{test_err[:3000]}"
            with trace_file.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps({**log_entry, "stage": "test", "rc": test_proc.returncode}) + "\n"
                )
            continue

        audit_report = output_dir / f"audit_report_{iteration}.json"
        audit_report.write_text(
            json.dumps(
                {
                    "crs": "crs-verified-remediator",
                    "mode": mode,
                    "role": role,
                    "iteration": iteration,
                    "rebuild_id": rebuild_id,
                    "patch_sha256": integrity.patch_sha256,
                    "canonical_diff_sha256": integrity.canonical_diff_sha256,
                    "touched_files": integrity.touched_files,
                    "test_skipped": test_skipped,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        # Never silently submit a patch whose test suite was skipped when strict integrity is on
        if test_skipped and strict_integrity:
            subprocess.run(["libCRS", "submit", "report", str(audit_report)], check=False)
            with trace_file.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            **log_entry,
                            "stage": "blocked_test_skipped",
                            "test_skipped": True,
                        }
                    )
                    + "\n"
                )
            return 0

        subprocess.run(["libCRS", "submit", "patch", str(patch_path)], check=False)
        subprocess.run(["libCRS", "submit", "report", str(audit_report)], check=False)
        with trace_file.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps(
                    {
                        **log_entry,
                        "stage": "submitted",
                        "test_skipped": test_skipped,
                    }
                )
                + "\n"
            )
        return 0

    return 0
