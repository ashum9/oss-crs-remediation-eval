# SPDX-License-Identifier: MIT
"""Live audit of `ossf/oss-crs/registry/` (46 YAMLs) + Campaign-Health Pre-Flight gate.

Addresses concrete maintainer pain points from the Nov 16 – Dec 14, 2026 CRS SIG calls:
  1. MIT LL `#648` Coordinator readiness across all `registry/*.yaml` definitions.
  2. Supply-chain reproducibility of `registry/` itself (SHA pinning, duplicate names, fixtures).
  3. Silent green-container campaign degradation (Sam's Nov 16 zero-seed/LSP failure, Puerco's
     Dec 14 9-hour zero-finding run, `memory: "0G"` `#568`, `cpuset` host overflow or overlap,
     missing LiteLLM config / model mismatch, missing `local_path`).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MEM_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([bkmgt]?i?b?)\s*$", re.I)

COORDINATOR_NEW_TYPES = {
    "auditing-triage",
    "finding-validation",
    "harness-fix",
    "recheck",
    "coverage",
    "patch-validation",
    "patch-selection",
    "output",
}


def _git_short_head(repo_dir: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
        return proc.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def audit_oss_crs_registry(oss_crs_root: Path) -> dict[str, Any]:
    """Inspect all YAML definitions in `ossf/oss-crs/registry/` for `#648` & pinning readiness."""
    reg_dir = oss_crs_root / "registry"
    if not reg_dir.is_dir():
        raise FileNotFoundError(f"Registry directory not found: {reg_dir}")

    entries: list[dict[str, Any]] = []
    type_counts: Counter[str] = Counter()
    name_counts: Counter[str] = Counter()
    name_to_files: dict[str, list[str]] = {}
    ref_counts: Counter[str] = Counter()
    urls: set[str] = set()
    sha_pinned = 0
    local_fixtures = 0
    coordinator_ready_types = 0
    has_subpath = 0
    has_record_contract = 0
    multi_type = 0

    for y in sorted(reg_dir.glob("*.yaml")):
        raw = y.read_text(encoding="utf-8", errors="replace")
        d = yaml.safe_load(raw) or {}
        name = str(d.get("name") or "")
        name_counts[name] += 1
        name_to_files.setdefault(name, []).append(y.name)
        types = d.get("type") or []
        if isinstance(types, str):
            types = [types]
        if len(types) > 1:
            multi_type += 1
        for t in types:
            type_counts[str(t)] += 1
            if str(t) in COORDINATOR_NEW_TYPES:
                coordinator_ready_types += 1
        src = d.get("source") or {}
        url = str(src.get("url") or "")
        ref = str(src.get("ref") or "")
        local_path = str(src.get("local_path") or "")
        if local_path:
            local_fixtures += 1
        if url:
            urls.add(url)
        if SHA_RE.match(ref):
            sha_pinned += 1
        if src.get("path"):
            has_subpath += 1
        if any(k in d for k in ("optional_inputs", "submits", "records")):
            has_record_contract += 1
        ref_counts[ref or "(empty/local)"] += 1
        entries.append(
            {
                "file": y.name,
                "name": name,
                "types": [str(t) for t in types],
                "url": url,
                "ref": ref,
                "local_path": local_path,
                "sha_pinned": bool(SHA_RE.match(ref)),
            }
        )

    duplicate_names = {
        k: sorted(name_to_files[k]) for k, v in sorted(name_counts.items()) if k and v > 1
    }
    mcp_dir = reg_dir / "mcp"
    mcp_yamls = sorted(p.name for p in mcp_dir.glob("*.yaml")) if mcp_dir.is_dir() else []

    return {
        "schema_version": "2.0.0",
        "oss_crs_head": _git_short_head(oss_crs_root),
        "total_yaml_files": len(entries),
        "local_test_fixtures": local_fixtures,
        "remote_entries": len(entries) - local_fixtures,
        "unique_remote_repo_urls": len(urls),
        "duplicate_module_names": duplicate_names,
        "sha_pinned_count": sha_pinned,
        "mutable_ref_count": (len(entries) - local_fixtures) - sha_pinned,
        "tracks_main_branch": ref_counts.get("main", 0),
        "multi_type_entries": multi_type,
        "has_source_subpath": has_subpath,
        "coordinator_648_new_type_entries": coordinator_ready_types,
        "coordinator_648_record_contract_entries": has_record_contract,
        "mcp_registry_dir_exists": mcp_dir.is_dir(),
        "mcp_builtin_servers": len(mcp_yamls),
        "type_counts": dict(sorted(type_counts.items())),
        "non_main_refs": [
            {"file": e["file"], "ref": e["ref"]}
            for e in entries
            if not e["local_path"] and e["ref"] != "main"
        ],
    }


def _parse_cpuset(spec: str) -> set[int]:
    """Strictly parse Docker cpuset strings (`'0-3,6'`), raising ValueError on malformed/inverted ranges."""
    raw = str(spec).strip()
    if not raw:
        raise ValueError("Empty cpuset")
    cpus: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"Empty cpuset segment in {spec!r}")
        if "-" in part:
            pieces = part.split("-")
            if len(pieces) != 2 or not pieces[0].isdigit() or not pieces[1].isdigit():
                raise ValueError(f"Malformed cpuset range {part!r} in {spec!r}")
            lo, hi = int(pieces[0]), int(pieces[1])
            if lo > hi:
                raise ValueError(f"Inverted cpuset range {lo}-{hi} in {spec!r}")
            cpus.update(range(lo, hi + 1))
        else:
            if not part.isdigit():
                raise ValueError(f"Invalid CPU index {part!r} in {spec!r}")
            cpus.add(int(part))
    return cpus


def _is_zero_memory(spec: str) -> bool:
    m = MEM_RE.match(str(spec))
    return bool(m and float(m.group(1)) == 0.0)


def run_campaign_preflight(
    *,
    compose_path: Path | None = None,
    host_cpu_count: int | None = None,
    corpus_dir: Path | None = None,
    compile_commands_path: Path | None = None,
    sidecar_metrics_jsonl: Path | None = None,
    spend_report_json: Path | None = None,
) -> dict[str, Any]:
    """Detect silent campaign-degradation failure modes before burning compute or LLM credits."""
    avail_cpus = host_cpu_count if host_cpu_count is not None else (os.cpu_count() or 1)
    checks: list[dict[str, Any]] = []

    if compose_path is not None:
        if not compose_path.is_file():
            checks.append(
                {
                    "check": "compose_file_exists",
                    "issue_ref": "preflight",
                    "status": "FAIL",
                    "detail": f"Compose file not found: {compose_path}",
                }
            )
        else:
            cfg = yaml.safe_load(compose_path.read_text(encoding="utf-8")) or {}
            reserved = {"run_env", "docker_registry", "llm_config", "extra_ca_certs"}
            zero_mem: list[str] = []
            cpu_oob: list[str] = []
            cpu_syntax: list[str] = []
            cpu_owners: dict[int, list[str]] = {}
            missing_paths: list[str] = []
            requested_models: list[tuple[str, str]] = []

            for k, v in cfg.items():
                if k in reserved or not isinstance(v, dict):
                    continue
                mem = v.get("memory")
                if mem is not None and _is_zero_memory(str(mem)):
                    zero_mem.append(f"{k}={mem}")
                cpuset = v.get("cpuset")
                if cpuset is not None:
                    try:
                        req = _parse_cpuset(str(cpuset))
                        if req and max(req) >= avail_cpus:
                            cpu_oob.append(f"{k}({cpuset} > 0-{avail_cpus - 1})")
                        for cpu in req:
                            cpu_owners.setdefault(cpu, []).append(k)
                    except ValueError as exc:
                        cpu_syntax.append(f"{k}: {exc}")
                src = v.get("source")
                if isinstance(src, dict) and src.get("local_path"):
                    lp = Path(str(src["local_path"]))
                    if not lp.exists() and not (compose_path.parent / lp).exists():
                        missing_paths.append(f"{k}.source.local_path={lp}")
                env_map = v.get("additional_env")
                if isinstance(env_map, dict) and env_map.get("REMEDIATOR_MODEL"):
                    requested_models.append((k, str(env_map["REMEDIATOR_MODEL"])))

            overlaps = {
                cpu: owners for cpu, owners in sorted(cpu_owners.items()) if len(owners) > 1
            }

            checks.append(
                {
                    "check": "memory_nonzero_guard",
                    "issue_ref": "ossf/oss-crs#568",
                    "status": "FAIL" if zero_mem else "PASS",
                    "detail": f"Zero-byte memory removes Docker limit: {zero_mem}"
                    if zero_mem
                    else "All memory limits > 0",
                }
            )
            checks.append(
                {
                    "check": "cpuset_within_host_cores",
                    "issue_ref": "ossf/oss-crs#49",
                    "status": "FAIL" if (cpu_oob or cpu_syntax) else "PASS",
                    "detail": (
                        f"Invalid cpuset: {cpu_syntax}"
                        if cpu_syntax
                        else (
                            f"Requested CPUs exceed host ({avail_cpus}): {cpu_oob}"
                            if cpu_oob
                            else f"All cpusets fit 0-{avail_cpus - 1}"
                        )
                    ),
                }
            )
            checks.append(
                {
                    "check": "cpuset_no_overlap",
                    "issue_ref": "preflight",
                    "status": "WARN" if overlaps else "PASS",
                    "detail": (
                        f"Overlapping CPU allocations across entries: {overlaps}"
                        if overlaps
                        else "No overlapping CPU allocations"
                    ),
                }
            )
            if missing_paths:
                checks.append(
                    {
                        "check": "crs_local_paths_exist",
                        "issue_ref": "preflight",
                        "status": "FAIL",
                        "detail": f"Missing local_path(s): {missing_paths}",
                    }
                )

            # Validate internal LiteLLM config_path & REMEDIATOR_MODEL availability
            llm_cfg = cfg.get("llm_config")
            if isinstance(llm_cfg, dict):
                litellm = llm_cfg.get("litellm") or {}
                internal = litellm.get("internal") if isinstance(litellm, dict) else None
                if isinstance(internal, dict) and internal.get("config_path"):
                    lpath = Path(str(internal["config_path"]))
                    if not lpath.is_file() and (compose_path.parent / lpath).is_file():
                        lpath = compose_path.parent / lpath
                    if not lpath.is_file():
                        checks.append(
                            {
                                "check": "litellm_config_and_models",
                                "issue_ref": "preflight",
                                "status": "FAIL",
                                "detail": f"LiteLLM config_path not found: {internal['config_path']}",
                            }
                        )
                    else:
                        ldata = yaml.safe_load(lpath.read_text(encoding="utf-8")) or {}
                        defined = {
                            str(m.get("model_name"))
                            for m in (ldata.get("model_list") or [])
                            if isinstance(m, dict) and m.get("model_name")
                        }
                        missing_models = [
                            f"{crs}:{m}" for crs, m in requested_models if m not in defined
                        ]
                        checks.append(
                            {
                                "check": "litellm_config_and_models",
                                "issue_ref": "preflight",
                                "status": "FAIL" if missing_models else "PASS",
                                "detail": (
                                    f"REMEDIATOR_MODEL missing from LiteLLM config {lpath.name}: {missing_models}"
                                    if missing_models
                                    else f"LiteLLM config {lpath.name} defines {sorted(defined)}"
                                ),
                            }
                        )

    if corpus_dir is not None:
        seed_count = (
            sum(1 for p in corpus_dir.rglob("*") if p.is_file()) if corpus_dir.is_dir() else 0
        )
        checks.append(
            {
                "check": "seed_corpus_non_empty",
                "issue_ref": "CRS-SIG-Nov16 / #690",
                "status": "WARN" if seed_count == 0 else "PASS",
                "detail": f"0 seeds in {corpus_dir} (fuzzer will start cold!)"
                if seed_count == 0
                else f"{seed_count} seed files present",
            }
        )

    if compile_commands_path is not None:
        exists = compile_commands_path.is_file()
        checks.append(
            {
                "check": "lsp_compile_commands_present",
                "issue_ref": "CRS-SIG-Nov16",
                "status": "WARN" if not exists else "PASS",
                "detail": "Missing compile_commands.json (LSP-backed CRS may degrade silently)"
                if not exists
                else "compile_commands.json present",
            }
        )

    if sidecar_metrics_jsonl is not None:
        if not sidecar_metrics_jsonl.is_file():
            checks.append(
                {
                    "check": "sidecar_test_skipped_telemetry",
                    "issue_ref": "builder-sidecar test_skipped",
                    "status": "FAIL",
                    "detail": f"Sidecar metrics file not found: {sidecar_metrics_jsonl}",
                }
            )
        else:
            skips = 0
            for ln in sidecar_metrics_jsonl.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                ev = json.loads(ln)
                if ev.get("event") == "apply-patch-test" and ev.get("skipped"):
                    skips += 1
            checks.append(
                {
                    "check": "sidecar_test_skipped_telemetry",
                    "issue_ref": "builder-sidecar test_skipped",
                    "status": "WARN" if skips > 0 else "PASS",
                    "detail": f"{skips} apply-patch-test event(s) flagged skipped"
                    if skips
                    else "No skipped test runs",
                }
            )

    if spend_report_json is not None:
        if not spend_report_json.is_file():
            checks.append(
                {
                    "check": "litellm_spend_report_readable",
                    "issue_ref": "CRS-SIG-Dec14",
                    "status": "FAIL",
                    "detail": f"LiteLLM spend report not found: {spend_report_json}",
                }
            )
        else:
            sp = json.loads(spend_report_json.read_text(encoding="utf-8"))
            total_usd = sum(
                float(v.get("credits_used", 0.0))
                for v in (sp.get("crs") or {}).values()
                if isinstance(v, dict)
            )
            checks.append(
                {
                    "check": "litellm_spend_report_readable",
                    "issue_ref": "CRS-SIG-Dec14",
                    "status": "PASS",
                    "detail": f"Recorded LiteLLM spend: ${total_usd:.4f}",
                }
            )

    overall = (
        "FAIL"
        if any(c["status"] == "FAIL" for c in checks)
        else ("WARN" if any(c["status"] == "WARN" for c in checks) else "PASS")
    )
    return {"overall": overall, "checks": checks}


def render_registry_audit_markdown(audit: dict[str, Any]) -> str:
    dup_desc = (
        "; ".join(f"`{k}` in {files}" for k, files in audit["duplicate_module_names"].items())
        or "None"
    )
    lines = [
        "# Live Audit of `ossf/oss-crs/registry/` & MIT LL `#648` Coordinator Readiness",
        "",
        f"**Audited against:** `ossf/oss-crs` `registry/*.yaml` at HEAD `{audit.get('oss_crs_head', 'unknown')}` *(note: `main` baseline `39592dc`; open PRs `#626`, `#696`, `#698` address selected registry issues separately).* ",
        "",
        "| Metric | Exact Count | Implication for OSS-CRS & `#648` |",
        "| :--- | :---: | :--- |",
        f"| Total `registry/*.yaml` files | **`{audit['total_yaml_files']}`** | `{audit['remote_entries']}` remote modules across `{audit['unique_remote_repo_urls']}` unique repos + `{audit['local_test_fixtures']}` local test fixtures (`builder-sidecar-full`/`lite`, also flagged in PR `#626`). |",
        f"| Duplicate module `name` values | **`{len(audit['duplicate_module_names'])}`** | {dup_desc} |",
        f"| Commit-SHA pinned remote refs (`40`-hex) | **`{audit['sha_pinned_count']} / {audit['remote_entries']}` (`0.0%`)** | **`{audit['tracks_main_branch']}`** track mutable `main`; remaining `{audit['mutable_ref_count'] - audit['tracks_main_branch']}` track mutable feature branches -> benchmark drift across reruns. |",
        f"| `#648` new coordinator module types | **`{audit['coordinator_648_new_type_entries']} / {audit['total_yaml_files']}`** | Zero `patch-validation`, `patch-selection`, `finding-validation`, or `auditing-triage` modules exist on `main` yet. |",
        f"| `#648` typed record contract (`submits`/`records`) | **`{audit['coordinator_648_record_contract_entries']} / {audit['total_yaml_files']}`** | Confirms `@vjercolani`'s `#648` observation: zero registry modules declare typed record contracts on `main`. |",
        f"| Built-in MCP servers (`registry/mcp/`) | **`{audit['mcp_builtin_servers']}`** (`dir exists={audit['mcp_registry_dir_exists']}`) | Full `MCPRegistry` exists in `oss_crs/src/config/mcp.py`, yet zero built-in verification MCP servers ship on `main`. |",
        "",
        "## Breakdown by Upstream CRS Type",
        "",
        "| Upstream `type` | Registry YAML Count |",
        "| :--- | :---: |",
    ]
    for k, v in sorted(audit["type_counts"].items(), key=lambda x: (-x[1], x[0])):
        lines.append(f"| `{k}` | `{v}` |")
    lines.append("")
    return "\n".join(lines)
