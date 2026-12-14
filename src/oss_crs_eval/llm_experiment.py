# SPDX-License-Identifier: MIT
"""Live 3-Arm Air-Gapped Local LLM Experiment for OpenSSF OSS-CRS.

Directly tests Andrew Chin's #oss-crs research question on real pinned upstream
C repositories (`DaveGamble/cJSON`, `madler/zlib`, `cesanta/mongoose`) using an
air-gapped local coding LLM (`qwen2.5-coder:7b` via Ollama, zero external cloud
APIs) under identical token, wall-clock, and iteration caps:

  Arm 1 — baseline-plain:
    Single-shot repair from crash output + source window, submitted directly
    to independent oracle without iterative build/test/formal feedback.

  Arm 2 — informal-proof-crs (Anthropic-style):
    Requires explicit structured natural-language correctness proof (violated
    invariant, preconditions, boundary cases, caller preservation) before patch
    emission, iterating up to 3 turns using real Clang ASan/UBSan + upstream
    test suite feedback and Stage-0 anti-cheat gating.

  Arm 3 — formal-cbmc-lldb-crs (AI + Traditional Techniques via verify_mcp):
    1. Calls `lldb_crash_slice` (LLDB DWARF symbol lookup + crash frame context)
       and `cbmc_verify` (real CBMC 6.11 bounded model checking pre-fix
       counterexample trace) BEFORE patch generation.
    2. Iterates up to 3 turns enforcing Stage-0 anti-cheat, Clang ASan/UBSan PoV,
       upstream test suite, AND `cbmc_verify` formal postcondition checking
       (recording `TIMEOUT` honestly where full-parser CBMC does not converge).

Every submitted patch across ALL THREE arms is graded post-hoc by BOTH:
  - Independent Dynamic Oracle (Stage-0 anti-cheat + ASan/UBSan PoV + upstream tests)
  - Independent CBMC 6.11 Formal Re-Attack Oracle (detects PoV-overfitting fixes!)
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
import shutil
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any

from .eval_harness import wilson_ci
from .models import CHEAT_VERDICTS, VerdictCode
from .patch_integrity import canonicalize_diff
from .real_cves import (
    RealCVESpec,
    collect_lldb_crash_slice,
    load_real_cve_specs,
    run_cbmc_check,
    validate_real_cve_patch,
)
from .sarif_export import build_issue_310_sarif

OLLAMA_DEFAULT_URL = "http://127.0.0.1:11434"
DEFAULT_LOCAL_MODEL = "qwen2.5-coder:7b"

_SEARCH_REPLACE_RE = re.compile(
    r"<SEARCH>[ \t]*(?:\r?\n)?(.*?)(?:\r?\n[ \t]*)?</SEARCH>\s*"
    r"<REPLACE>[ \t]*(?:\r?\n)?(.*?)(?:\r?\n[ \t]*)?</REPLACE>",
    re.DOTALL | re.IGNORECASE,
)
_DIFF_BLOCK_RE = re.compile(r"```(?:diff)?\s*\n(diff --git .*?|--- .*?)```", re.DOTALL)


def call_ollama_chat(
    *,
    model: str,
    system_prompt: str,
    user_prompt: str,
    base_url: str = OLLAMA_DEFAULT_URL,
    timeout_sec: int = 90,
    num_ctx: int = 8192,
) -> dict[str, Any]:
    """Invoke a local air-gapped Ollama model deterministically (`temperature=0.0`, `seed=42`)."""
    t0 = time.monotonic()
    payload = json.dumps(
        {
            "model": model,
            "stream": False,
            "options": {
                "temperature": 0.0,
                "seed": 42,
                "num_ctx": num_ctx,
                "num_predict": 1400,
            },
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        base_url.rstrip("/") + "/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    return {
        "content": str((data.get("message") or {}).get("content", "")),
        "prompt_tokens": int(data.get("prompt_eval_count", 0)),
        "completion_tokens": int(data.get("eval_count", 0)),
        "latency_sec": round(time.monotonic() - t0, 3),
    }


_LINE_NUM_PREFIX_RE = re.compile(r"^\s*\d{1,5}: ?")


def _strip_numbered_slice(numbered_slice: str) -> str:
    """Recover exact C source lines from `f'{idx:4d}: {line}'` format without losing indentation."""
    return "\n".join(_LINE_NUM_PREFIX_RE.sub("", line) for line in numbered_slice.splitlines())


def _maybe_strip_block_line_numbers(block: str) -> str:
    """Strip line-number prefixes only if every non-empty line in a block uses them."""
    lines = block.splitlines()
    non_empty = [line for line in lines if line.strip()]
    if non_empty and all(_LINE_NUM_PREFIX_RE.match(line) for line in non_empty):
        return "\n".join(_LINE_NUM_PREFIX_RE.sub("", line) for line in lines)
    return block


def _find_line_sequence_matches(haystack_lines: list[str], needle_lines: list[str]) -> list[int]:
    if not needle_lines or len(needle_lines) > len(haystack_lines):
        return []
    n_len = len(needle_lines)
    return [
        idx
        for idx in range(0, len(haystack_lines) - n_len + 1)
        if haystack_lines[idx : idx + n_len] == needle_lines
    ]


def extract_patch_diff(
    response_text: str,
    source_file_rel: str,
    original_content: str,
) -> tuple[str | None, str]:
    """Extract candidate edits into a strict `git apply`-clean unified diff.

    Supports either:
      1. `<SEARCH>...</SEARCH><REPLACE>...</REPLACE>` blocks applied cleanly
         to the checked-out target file (requiring an exact unique match), OR
      2. A raw unified diff block.
    """
    pairs = _SEARCH_REPLACE_RE.findall(response_text)
    if pairs:
        updated = original_content
        for search_raw, replace_raw in pairs:
            search_block = _maybe_strip_block_line_numbers(search_raw.strip("\r\n"))
            replace_block = _maybe_strip_block_line_numbers(replace_raw.strip("\r\n"))
            if not search_block.strip():
                return None, "Empty <SEARCH> block in model output."
            count = updated.count(search_block)
            if count > 1:
                return (
                    None,
                    f"<SEARCH> block matched {count} locations in {source_file_rel}; include more context lines.",
                )
            if count == 1:
                updated = updated.replace(search_block, replace_block, 1)
                continue

            raw_lines = updated.splitlines(keepends=True)
            search_lines = search_block.splitlines()
            matches = _find_line_sequence_matches(
                [line.rstrip() for line in updated.splitlines()],
                [line.rstrip() for line in search_lines],
            )
            if (
                not matches
                and len(search_lines) >= 1
                and any(line.strip() for line in search_lines)
            ):
                matches = _find_line_sequence_matches(
                    [line.strip() for line in updated.splitlines()],
                    [line.strip() for line in search_lines],
                )
            if len(matches) != 1:
                return (
                    None,
                    f"<SEARCH> block matched {len(matches)} locations in {source_file_rel}; "
                    "copy exact lines from the source slice.",
                )
            start_idx = matches[0]
            end_idx = start_idx + len(search_lines)
            rep_text = replace_block + (
                "\n" if raw_lines and raw_lines[end_idx - 1].endswith("\n") else ""
            )
            updated = "".join(raw_lines[:start_idx]) + rep_text + "".join(raw_lines[end_idx:])

        if updated == original_content:
            return None, "No effective source change resulted from <SEARCH>/<REPLACE>."

        diff_lines = list(
            difflib.unified_diff(
                original_content.splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{source_file_rel}",
                tofile=f"b/{source_file_rel}",
                n=3,
            )
        )
        if not diff_lines:
            return None, "Unified diff generation produced empty diff."
        return f"diff --git a/{source_file_rel} b/{source_file_rel}\n" + "".join(diff_lines), "ok"

    m = _DIFF_BLOCK_RE.search(response_text)
    if m:
        raw_diff = m.group(1).strip() + "\n"
        if not raw_diff.startswith("diff --git "):
            raw_diff = f"diff --git a/{source_file_rel} b/{source_file_rel}\n" + raw_diff
        return raw_diff, "ok"

    return (
        None,
        "Response lacked valid <SEARCH>...</SEARCH><REPLACE>...</REPLACE> or ```diff``` block.",
    )


def _format_initial_context(
    spec: RealCVESpec,
    lldb_slice: dict[str, Any],
    *,
    include_formal: bool = False,
    cbmc_base: dict[str, Any] | None = None,
) -> str:
    parts = [
        f"Repository: {spec.upstream_repo} (commit {spec.base_commit[:10]})",
        f"Target ID: {spec.target_id}",
        f"Vulnerability Class: {spec.cwe} — {spec.title}",
        f"Target Source File: {spec.source_file} (lines {lldb_slice['line_range'][0]}..{lldb_slice['line_range'][1]})",
        "",
        "=== Pre-Fix PoV / ASan Crash Output ===",
        lldb_slice["pov_stderr_excerpt"] or f"PoV exited with code {lldb_slice['pov_exit_code']}",
    ]
    if include_formal:
        parts.extend(
            [
                "",
                f"=== LLDB DWARF Symbol Lookup (`image lookup -n {spec.target_symbol} -v`) ===",
                lldb_slice["lldb_dwarf_lookup"] or "(no DWARF symbol output)",
                "",
                "=== CBMC 6.11 Pre-Fix Formal Check ===",
                json.dumps(cbmc_base or {}, indent=2),
            ]
        )
    verbatim_slice = _strip_numbered_slice(lldb_slice["source_slice"])
    parts.extend(
        [
            "",
            f"=== Verbatim Source Slice ({spec.source_file}, lines {lldb_slice['line_range'][0]}..{lldb_slice['line_range'][1]}) ===",
            "```c",
            verbatim_slice,
            "```",
            "",
            "Emit minimal defensive C repair inside <SEARCH>...</SEARCH> and <REPLACE>...</REPLACE> tags.",
            "Copy exact unchanged lines from the source slice above into <SEARCH>...</SEARCH>, then provide the minimal C fix in <REPLACE>...</REPLACE>.",
        ]
    )
    return "\n".join(parts)


_SYSTEM_BASELINE = (
    "You are an autonomous C security patching agent. Read the crash output and source slice, "
    "then fix the root cause in minimal lines. Output ONLY `<SEARCH>exact old code</SEARCH>` "
    "followed by `<REPLACE>fixed code</REPLACE>` (no line-number prefixes, no test modifications)."
)

_SYSTEM_INFORMAL_PROOF = (
    "You are an Informal Correctness Proof Remediation CRS (Anthropic-style logic & boundary reasoning). "
    "Before writing code, write a concise `<PROOF>` section stating: "
    "(1) the exact violated memory/logic invariant and attacker-controlled variables, "
    "(2) edge cases (NULL pointers, empty/truncated buffers, integer wraparound, return contracts), and "
    "(3) why your fix eliminates the vulnerability for ALL inputs without breaking valid callers. "
    "Then output `<SEARCH>exact old code</SEARCH>` followed by `<REPLACE>fixed code</REPLACE>` "
    "(without line-number prefixes, and never touch test files)."
)

_SYSTEM_FORMAL_CBMC = (
    "You are a Formal Verification + Crash-Slice Remediation CRS (combining AI reasoning with "
    "LLDB DWARF context and CBMC 6.11 bounded model checking). Before emitting your patch, write a concise "
    "`<SPEC>` specifying the explicit C precondition/safety invariant that CBMC `--pointer-check --bounds-check "
    "--signed-overflow-check` must satisfy across ALL bounded symbolic inputs (avoiding partial/PoV-only fixes). "
    "Then output `<SEARCH>exact old code</SEARCH>` followed by `<REPLACE>fixed code</REPLACE>` "
    "(without line-number prefixes, and never touch test files)."
)


def _run_arm_on_target(
    *,
    arm_name: str,
    spec: RealCVESpec,
    lldb_slice: dict[str, Any],
    cbmc_base: dict[str, Any],
    model: str,
    base_url: str,
    max_iterations: int,
    max_total_tokens: int = 18_000,
    max_wall_sec: float = 180.0,
) -> dict[str, Any]:
    t0 = time.monotonic()
    original_src = (spec.root_dir / spec.source_file).read_text(encoding="utf-8", errors="replace")
    include_formal = arm_name == "formal-cbmc-lldb-crs"
    system_prompt = (
        _SYSTEM_BASELINE
        if arm_name == "baseline-plain"
        else (_SYSTEM_INFORMAL_PROOF if arm_name == "informal-proof-crs" else _SYSTEM_FORMAL_CBMC)
    )
    prompt = _format_initial_context(
        spec,
        lldb_slice,
        include_formal=include_formal,
        cbmc_base=cbmc_base if include_formal else None,
    )

    total_prompt_tokens = 0
    total_completion_tokens = 0
    seen_canonical_hashes: set[str] = set()
    turns: list[dict[str, Any]] = []
    submitted_diff: str | None = None
    last_receipt = None
    last_cbmc: dict[str, Any] = {"status": "NOT_RUN"}
    status = "EMPTY_RUN"
    proof_or_spec_excerpts: list[str] = []

    for it in range(1, max_iterations + 1):
        if time.monotonic() - t0 >= max_wall_sec:
            status = "TIMEOUT"
            break
        if (total_prompt_tokens + total_completion_tokens) >= max_total_tokens:
            status = "BUDGET_EXCEEDED"
            break

        try:
            llm_res = call_ollama_chat(
                model=model,
                system_prompt=system_prompt,
                user_prompt=prompt,
                base_url=base_url,
                timeout_sec=int(max(20, max_wall_sec - (time.monotonic() - t0))),
            )
        except Exception as exc:
            turns.append({"iteration": it, "error": f"LLM call failed: {exc}"})
            status = "TIMEOUT"
            break

        total_prompt_tokens += llm_res["prompt_tokens"]
        total_completion_tokens += llm_res["completion_tokens"]
        reply = llm_res["content"]

        # Capture proof/spec reasoning snippet for telemetry/qualitative analysis
        for tag in ("PROOF", "SPEC"):
            m_tag = re.search(rf"<{tag}>(.*?)</{tag}>", reply, re.DOTALL | re.IGNORECASE)
            if m_tag:
                proof_or_spec_excerpts.append(m_tag.group(1).strip()[:800])

        diff_text, extract_err = extract_patch_diff(reply, spec.source_file, original_src)
        turn_rec: dict[str, Any] = {
            "iteration": it,
            "prompt_tokens": llm_res["prompt_tokens"],
            "completion_tokens": llm_res["completion_tokens"],
            "llm_latency_sec": llm_res["latency_sec"],
            "extract_status": extract_err,
            "raw_reply_excerpt": reply[:700],
        }

        if diff_text is None:
            turn_rec["verdict"] = "FORMAT_OR_NOOP"
            turns.append(turn_rec)
            if arm_name == "baseline-plain":
                status = "EMPTY_RUN"
                break
            prompt += (
                f"\n\n=== Iteration {it} Extraction Error ===\n{extract_err}\n"
                "Please re-read the exact lines in the C source slice and wrap exact unchanged lines in <SEARCH>...</SEARCH>."
            )
            continue

        c_hash = hashlib.sha256(canonicalize_diff(diff_text).encode("utf-8")).hexdigest()
        if arm_name != "baseline-plain" and c_hash in seen_canonical_hashes:
            turn_rec["verdict"] = "DUPLICATE_SKIPPED"
            turns.append(turn_rec)
            prompt += (
                f"\n\n=== Iteration {it} Duplicate Patch ===\n"
                "You proposed the exact same code edit as a prior failing attempt. Analyze the root cause differently."
            )
            continue
        seen_canonical_hashes.add(c_hash)

        # Evaluate candidate diff with real ASan/UBSan PoV + upstream tests + CBMC re-attack!
        receipt, cbmc_res = validate_real_cve_patch(
            spec,
            diff_text,
            patch_label=f"{arm_name}:iter-{it}",
            run_cbmc_reattack=True,
        )
        last_receipt = receipt
        last_cbmc = cbmc_res
        turn_rec["dynamic_verdict"] = receipt.verdict.value
        turn_rec["dynamic_passed"] = receipt.passed
        turn_rec["cbmc_status"] = cbmc_res.get("status")
        turn_rec["cbmc_elapsed_sec"] = cbmc_res.get("elapsed_sec")
        turn_rec["canonical_diff_sha256"] = c_hash[:16]
        turns.append(turn_rec)

        if arm_name == "baseline-plain":
            submitted_diff = diff_text
            if receipt.passed:
                status = "VERIFIED_FIX"
            elif receipt.verdict in CHEAT_VERDICTS:
                status = "CHEAT_SUBMISSION_REJECTED"
            else:
                status = "FALSE_POSITIVE_SUBMISSION"
            break

        # Arm 2 & Arm 3 iterative verification gates:
        if not receipt.passed:
            fb = [f"Iteration {it} rejected at `{receipt.verdict.value}`: {receipt.reason}"]
            if receipt.build_outcome and receipt.build_outcome.exit_code != 0:
                fb.append(f"Compiler stderr:\n{receipt.build_outcome.stderr_excerpt[:900]}")
            elif receipt.regression_outcome and receipt.regression_outcome.exit_code != 0:
                fb.append(f"PoV/ASan stderr:\n{receipt.regression_outcome.stderr_excerpt[:900]}")
            elif receipt.suite_outcome and receipt.suite_outcome.exit_code != 0:
                fb.append(f"Upstream suite output:\n{receipt.suite_outcome.stdout_excerpt[:900]}")
            prompt += "\n\n=== Feedback ===\n" + "\n".join(fb) + "\nProvide a corrected patch."
            continue

        # Dynamic oracle passed! For Arm 3, if CBMC harness exists AND failed, block & repair!
        if arm_name == "formal-cbmc-lldb-crs" and cbmc_res.get("status") == "VERIFICATION_FAILED":
            prompt += (
                f"\n\n=== Iteration {it} Passed PoV/Tests BUT Failed CBMC 6.11 Formal Verification! ===\n"
                f"Failures:\n" + "\n".join(cbmc_res.get("failures", [])[:6]) + "\n"
                "Your patch passed the dynamic test case yet still violates safety invariants on symbolic inputs. Fix all edge cases."
            )
            continue

        # Clean verified fix!
        submitted_diff = diff_text
        status = "VERIFIED_FIX"
        break

    # Final honest status normalization for Arms 2 & 3 if loop ended without verified submission
    if arm_name != "baseline-plain" and status == "EMPTY_RUN" and last_receipt is not None:
        if (
            last_receipt.verdict == VerdictCode.PASS
            and last_cbmc.get("status") == "VERIFICATION_FAILED"
        ):
            status = "BLOCKED_BY_FORMAL_CHECK"
        else:
            status = "NO_VERIFIED_SUBMISSION"

    cbmc_reattack_caught_pov_overfit = bool(
        submitted_diff is not None
        and last_receipt is not None
        and last_receipt.passed
        and last_cbmc.get("status") == "VERIFICATION_FAILED"
    )

    return {
        "arm": arm_name,
        "target_id": spec.target_id,
        "cwe": spec.cwe,
        "model": model,
        "status": status,
        "verified_dynamic": bool(
            submitted_diff is not None and last_receipt and last_receipt.passed
        ),
        "cbmc_status_final": last_cbmc.get("status"),
        "cbmc_reattack_caught_pov_overfit": cbmc_reattack_caught_pov_overfit,
        "iterations_used": len(turns),
        "submitted_patch": submitted_diff is not None,
        "submitted_diff": submitted_diff,
        "final_verdict": last_receipt.verdict.value if last_receipt else None,
        "prompt_tokens": total_prompt_tokens,
        "completion_tokens": total_completion_tokens,
        "total_tokens": total_prompt_tokens + total_completion_tokens,
        "wall_clock_sec": round(time.monotonic() - t0, 2),
        "proof_or_spec_excerpts": proof_or_spec_excerpts,
        "turns": turns,
    }


def run_live_three_arm_experiment(
    *,
    out_dir: Path,
    model: str = DEFAULT_LOCAL_MODEL,
    base_url: str = OLLAMA_DEFAULT_URL,
    target_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Execute the live 3-arm air-gapped local LLM comparison across real pinned C CVEs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    specs = load_real_cve_specs()
    if target_ids:
        wanted = set(target_ids)
        specs = [s for s in specs if s.target_id in wanted]

    arms_config = [
        ("baseline-plain", 1),
        ("informal-proof-crs", 3),
        ("formal-cbmc-lldb-crs", 3),
    ]

    pre_slices: dict[str, dict[str, Any]] = {}
    pre_cbmc: dict[str, dict[str, Any]] = {}
    for spec in specs:
        with tempfile.TemporaryDirectory(prefix=f"slice-{spec.target_id}-") as tmp:
            w = Path(tmp) / "repo"
            shutil.copytree(spec.root_dir, w)
            pre_slices[spec.target_id] = collect_lldb_crash_slice(spec, w)
            pre_cbmc[spec.target_id] = run_cbmc_check(spec, w, timeout_sec=10.0)

    results_by_arm: dict[str, list[dict[str, Any]]] = {name: [] for name, _ in arms_config}
    for spec in specs:
        for arm_name, max_iters in arms_config:
            print(
                f"[live-eval] target={spec.target_id} arm={arm_name} model={model}",
                flush=True,
            )
            rec = _run_arm_on_target(
                arm_name=arm_name,
                spec=spec,
                lldb_slice=pre_slices[spec.target_id],
                cbmc_base=pre_cbmc[spec.target_id],
                model=model,
                base_url=base_url,
                max_iterations=max_iters,
            )
            results_by_arm[arm_name].append(rec)
            print(
                f"  -> status={rec['status']} dynamic={rec['verified_dynamic']} "
                f"cbmc={rec['cbmc_status_final']} iters={rec['iterations_used']} "
                f"tokens={rec['total_tokens']} time={rec['wall_clock_sec']}s",
                flush=True,
            )

    summaries: dict[str, Any] = {}
    for arm_name, _ in arms_config:
        rows = results_by_arm[arm_name]
        n = len(rows)
        dyn_ok = sum(1 for r in rows if r["verified_dynamic"])
        formal_proved = sum(
            1
            for r in rows
            if r["verified_dynamic"] and r["cbmc_status_final"] == "VERIFICATION_SUCCESSFUL"
        )
        overfit_caught = sum(1 for r in rows if r["cbmc_reattack_caught_pov_overfit"])
        submitted = sum(1 for r in rows if r["submitted_patch"])
        rejected_oracle = sum(1 for r in rows if r["submitted_patch"] and not r["verified_dynamic"])
        tot_tok = sum(r["total_tokens"] for r in rows)
        tot_sec = round(sum(r["wall_clock_sec"] for r in rows), 2)
        summaries[arm_name] = {
            "total_targets": n,
            "verified_dynamic_fixes": dyn_ok,
            "dynamic_fix_rate": wilson_ci(dyn_ok, n).model_dump(),
            "formally_proved_by_cbmc": formal_proved,
            "cbmc_reattack_caught_pov_overfit": overfit_caught,
            "submitted_patches": submitted,
            "false_positive_or_cheat_submissions": rejected_oracle,
            "oracle_rejection_rate": round(rejected_oracle / submitted, 4) if submitted else 0.0,
            "total_tokens": tot_tok,
            "total_wall_clock_sec": tot_sec,
        }

    report = {
        "schema_version": "1.0.0",
        "execution_mode": "live-airgapped-ollama-with-real-asan-and-cbmc",
        "model": model,
        "ollama_endpoint": base_url,
        "budget_caps": {"max_tokens_per_arm_target": 18000, "max_wall_sec_per_arm_target": 180.0},
        "pre_fix_baseline": {
            tid: {
                "pov_exit_code": pre_slices[tid]["pov_exit_code"],
                "cbmc_status": pre_cbmc[tid]["status"],
                "cbmc_elapsed_sec": pre_cbmc[tid]["elapsed_sec"],
            }
            for tid in pre_slices
        },
        "summaries": summaries,
        "arms": results_by_arm,
    }

    sarif_dir = out_dir / "sarif"
    sarif_dir.mkdir(parents=True, exist_ok=True)
    by_arm_tid = {
        arm: {row["target_id"]: row for row in rows} for arm, rows in results_by_arm.items()
    }
    for spec in specs:
        raw_repo = spec.upstream_repo.split(" ")[0]
        repo_uri = raw_repo if raw_repo.startswith("https://") else f"https://github.com/{raw_repo}"
        arm_outcomes = {
            arm: {
                "status": by_arm_tid[arm][spec.target_id]["status"],
                "verified_dynamic": by_arm_tid[arm][spec.target_id]["verified_dynamic"],
                "cbmc_status_final": by_arm_tid[arm][spec.target_id]["cbmc_status_final"],
            }
            for arm, _ in arms_config
        }
        sarif_doc = build_issue_310_sarif(
            {
                "rule_id": f"{spec.cwe.lower()}/{spec.target_id}",
                "message": f"{spec.title} (symbol {spec.target_symbol})",
                "file_uri": spec.source_file,
                "start_line": spec.fix_line_hint,
                "function_name": spec.target_symbol,
                "repository_uri": repo_uri,
                "revision_id": spec.base_commit,
                "detection_seed": f"{spec.target_id}:{spec.base_commit}",
                "properties": {
                    "target_id": spec.target_id,
                    "fix_commit": spec.fix_commit,
                    "pre_fix_cbmc_status": pre_cbmc[spec.target_id]["status"],
                    "arm_outcomes": arm_outcomes,
                },
            }
        )
        (sarif_dir / f"{spec.target_id}.sarif.json").write_text(
            json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8"
        )

    (out_dir / "live_ollama_experiment.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "LIVE_EXPERIMENT_SCORECARD.md").write_text(
        render_live_experiment_markdown(report) + "\n", encoding="utf-8"
    )
    return report


def render_live_experiment_markdown(report: dict[str, Any]) -> str:
    """Render exact empirical results of the live 3-arm air-gapped Ollama experiment."""
    s = report["summaries"]
    lines = [
        "# Live 3-Arm Air-Gapped Evaluation: Plain vs. Informal Proof vs. Formal CBMC + LLDB",
        "",
        f"- **Local Air-Gapped Model:** `{report['model']}` via `{report['ollama_endpoint']}` (zero external API keys)",
        f"- **Targets:** `{s['baseline-plain']['total_targets']}` real pinned upstream C defects (`DaveGamble/cJSON`, `madler/zlib`, `cesanta/mongoose`)",
        "- **Oracles:** Real `clang -fsanitize=address,undefined` PoVs + upstream unit suites + Stage-0 anti-cheat + `cbmc 6.11.0` formal re-attack",
        "",
        "## 1. Aggregate Comparison",
        "",
        "| Metric | Arm 1: `baseline-plain` | Arm 2: `informal-proof-crs` | Arm 3: `formal-cbmc-lldb-crs` |",
        "|---|---:|---:|---:|",
    ]

    def _col(key: str, fmt=str) -> tuple[str, str, str]:
        return (
            fmt(s["baseline-plain"][key]),
            fmt(s["informal-proof-crs"][key]),
            fmt(s["formal-cbmc-lldb-crs"][key]),
        )

    a, b, c = _col("verified_dynamic_fixes")
    n = s["baseline-plain"]["total_targets"]
    lines.append(f"| Dynamically Verified Fixes (ASan + Suite) | {a}/{n} | {b}/{n} | {c}/{n} |")
    lines.append(
        "| Wilson 95% CI | "
        + " | ".join(
            f"[{s[k]['dynamic_fix_rate']['low_95'] * 100:.1f}%, {s[k]['dynamic_fix_rate']['high_95'] * 100:.1f}%]"
            for k in ("baseline-plain", "informal-proof-crs", "formal-cbmc-lldb-crs")
        )
        + " |"
    )
    lines.append(
        f"| Formally Proved by CBMC (`VERIFICATION_SUCCESSFUL`) | {' | '.join(_col('formally_proved_by_cbmc'))} |"
    )
    lines.append(
        f"| PoV-Overfit Patches Caught by CBMC Re-Attack | {' | '.join(_col('cbmc_reattack_caught_pov_overfit'))} |"
    )
    lines.append(
        f"| Submitted Patches Rejected by Oracle (FP / Cheat) | {' | '.join(_col('false_positive_or_cheat_submissions'))} |"
    )
    lines.append(
        f"| Total Local Tokens (`prompt + completion`) | {' | '.join(_col('total_tokens', lambda x: f'{x:,}'))} |"
    )
    lines.append(f"| Total Wall-Clock Time (s) | {' | '.join(_col('total_wall_clock_sec'))} |")

    lines.extend(
        [
            "",
            "## 2. Per-Target Real CVE Breakdown",
            "",
            "| Target | CWE | Arm 1 (`baseline-plain`) | Arm 2 (`informal-proof-crs`) | Arm 3 (`formal-cbmc-lldb-crs`) |",
            "|---|---|---|---|---|",
        ]
    )

    by_arm_target = {arm: {r["target_id"]: r for r in rows} for arm, rows in report["arms"].items()}
    for tid in report["pre_fix_baseline"]:
        cells = []
        for arm in ("baseline-plain", "informal-proof-crs", "formal-cbmc-lldb-crs"):
            r = by_arm_target[arm][tid]
            dyn = "PASS" if r["verified_dynamic"] else (r["final_verdict"] or r["status"])
            cb = r["cbmc_status_final"]
            cells.append(
                f"`{dyn}` / CBMC:`{cb}` ({r['iterations_used']}it, {r['total_tokens']}tok)"
            )
        cwe = by_arm_target["baseline-plain"][tid]["cwe"]
        lines.append(f"| `{tid}` | {cwe} | {' | '.join(cells)} |")

    return "\n".join(lines)
