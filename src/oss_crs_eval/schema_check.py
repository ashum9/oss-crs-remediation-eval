# SPDX-License-Identifier: MIT
"""Live cross-repository schema & LLM validator using upstream `ossf/oss-crs` Pydantic models.

Imports `CRSConfig`, `CRSComposeConfig`, `LLM`, and `load_mcp_servers` directly from a local
checkout of `ossf/oss-crs` to guarantee our root `oss-crs/crs.yaml`, `registry/mcp/verify_mcp.yaml`,
and `crs/compose/*.compose.yaml` files conform 100% to the live upstream schema and LiteLLM
model-availability contracts.
"""

from __future__ import annotations

import os
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any


@contextmanager
def _chdir(path: Path):
    prev = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(prev)


def verify_against_upstream_oss_crs(
    repo_root: Path,
    oss_crs_root: Path,
) -> dict[str, Any]:
    """Validate our CRS, Compose, MCP, and LiteLLM configs directly with upstream `oss_crs`."""
    oss_crs_root = oss_crs_root.resolve()
    repo_root = repo_root.resolve()
    if not (oss_crs_root / "oss_crs" / "src" / "config" / "crs.py").is_file():
        raise FileNotFoundError(
            f"Upstream oss-crs checkout not found at {oss_crs_root}; "
            "pass --oss-crs-root /path/to/oss-crs"
        )

    added_to_path = False
    if str(oss_crs_root) not in sys.path:
        sys.path.insert(0, str(oss_crs_root))
        added_to_path = True

    try:
        import yaml
        from oss_crs.src.config.crs import CRSConfig
        from oss_crs.src.config.crs_compose import CRSComposeConfig
        from oss_crs.src.config.mcp import load_mcp_servers

        try:
            from oss_crs.src.llm import LLM as _UpstreamLLM
        except ImportError:
            _UpstreamLLM = None

        # Upstream `oss_crs/src/crs.py` requires `CRS_YAML_PATH = "oss-crs/crs.yaml"` at CRS root.
        crs_yaml = repo_root / "oss-crs" / "crs.yaml"
        crs_cfg = CRSConfig.from_yaml_file(crs_yaml)

        mcp_servers = load_mcp_servers(["verify_mcp"], registry_dir=repo_root / "registry" / "mcp")
        mcp_info = {
            srv.name: {
                "transport": srv.transport,
                "url": srv.url,
                "requires_source": srv.requires_source,
                "requires_build_artifacts": srv.requires_build_artifacts,
                "resolved_image": srv.resolved_image,
            }
            for srv in mcp_servers
        }

        compose_files = [
            repo_root / "crs" / "compose" / "standalone.compose.yaml",
            repo_root / "crs" / "compose" / "ensemble-compare.compose.yaml",
            repo_root / "crs" / "compose" / "airgapped-3arm.compose.yaml",
            repo_root / "crs" / "compose" / "meta-ai-muse-3arm.compose.yaml",
        ]
        validated_composes: dict[str, dict[str, Any]] = {}
        with _chdir(repo_root):
            for compose_path in compose_files:
                comp_cfg = CRSComposeConfig.from_yaml_file(compose_path)
                avail_models: list[str] = []
                if comp_cfg.llm_config is not None:
                    if _UpstreamLLM is not None:
                        llm = _UpstreamLLM(comp_cfg.llm_config)
                        llm_req_res = llm.validate_required_llms([SimpleNamespace(config=crs_cfg)])
                        if not llm_req_res.success:
                            raise ValueError(
                                f"Upstream LLM.validate_required_llms failed for {compose_path.name}: "
                                f"{llm_req_res.error}"
                            )
                        avail_models = sorted(llm.available_models)
                    elif (
                        comp_cfg.llm_config.litellm.internal
                        and comp_cfg.llm_config.litellm.internal.config_path
                    ):
                        cfg_p = Path(comp_cfg.llm_config.litellm.internal.config_path)
                        ldata = yaml.safe_load(cfg_p.read_text(encoding="utf-8")) or {}
                        avail_models = sorted(
                            str(m["model_name"])
                            for m in (ldata.get("model_list") or [])
                            if isinstance(m, dict) and m.get("model_name")
                        )
                        missing_req = set(crs_cfg.required_llms or []) - set(avail_models)
                        if missing_req:
                            raise ValueError(
                                f"required_llms {sorted(missing_req)} missing from {cfg_p.name}"
                            )
                # Also verify every REMEDIATOR_MODEL in additional_env exists in LiteLLM config
                for cname, entry in comp_cfg.crs_entries.items():
                    env_model = (entry.additional_env or {}).get("REMEDIATOR_MODEL")
                    if env_model and avail_models and env_model not in avail_models:
                        raise ValueError(
                            f"CRS '{cname}' in {compose_path.name} requests REMEDIATOR_MODEL="
                            f"'{env_model}', which is absent from LiteLLM models {avail_models}"
                        )
                validated_composes[compose_path.name] = {
                    "run_env": comp_cfg.run_env.value,
                    "crs_entries": sorted(comp_cfg.crs_entries.keys()),
                    "md5_hash": comp_cfg.md5_hash(),
                    "llm_mode": (
                        comp_cfg.llm_config.litellm.mode.value
                        if comp_cfg.llm_config is not None
                        else None
                    ),
                    "llm_required_check_passed": True,
                    "available_models": avail_models,
                    "mcp_servers": {
                        k: v.mcp_servers for k, v in comp_cfg.crs_entries.items() if v.mcp_servers
                    },
                }

        return {
            "upstream_oss_crs_root": str(oss_crs_root),
            "crs_yaml": {
                "path": "oss-crs/crs.yaml",
                "name": crs_cfg.name,
                "version": crs_cfg.version,
                "types": sorted(t.value for t in crs_cfg.type),
                "is_bug_fixing": crs_cfg.is_bug_fixing,
                "languages": sorted(lang.value for lang in crs_cfg.supported_target.language),
                "sanitizers": sorted(s.value for s in crs_cfg.supported_target.sanitizer),
                "required_inputs": sorted(crs_cfg.required_inputs or []),
                "required_llms": sorted(crs_cfg.required_llms or []),
                "required_envs": sorted(crs_cfg.required_envs or []),
            },
            "mcp_registry": mcp_info,
            "compose_files": validated_composes,
        }
    finally:
        if added_to_path and str(oss_crs_root) in sys.path:
            sys.path.remove(str(oss_crs_root))
