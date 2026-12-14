# SPDX-License-Identifier: MIT
"""Cross-repository schema & LLM compliance test against live upstream ossf/oss-crs Pydantic models."""

import subprocess
from pathlib import Path

import pytest

from oss_crs_eval.schema_check import verify_against_upstream_oss_crs


def test_crs_and_compose_configs_validate_against_upstream_oss_crs() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    upstream_root = repo_root.parent / "oss-crs"
    if not (upstream_root / "oss_crs" / "src" / "config" / "crs.py").is_file():
        pytest.skip("Sibling ossf/oss-crs checkout not present")

    result = verify_against_upstream_oss_crs(repo_root, upstream_root)
    assert result["crs_yaml"]["path"] == "oss-crs/crs.yaml"
    assert result["crs_yaml"]["name"] == "crs-verified-remediator"
    assert result["crs_yaml"]["version"] == "0.2.0"
    assert result["crs_yaml"]["is_bug_fixing"] is True
    assert result["crs_yaml"]["required_llms"] == []
    assert "c" in result["crs_yaml"]["languages"]
    assert "python" in result["crs_yaml"]["languages"]
    for cname in (
        "standalone.compose.yaml",
        "ensemble-compare.compose.yaml",
        "airgapped-3arm.compose.yaml",
        "meta-ai-muse-3arm.compose.yaml",
    ):
        assert cname in result["compose_files"]
        assert result["compose_files"][cname]["llm_required_check_passed"] is True
    assert result["compose_files"]["ensemble-compare.compose.yaml"]["crs_entries"] == [
        "baseline-single-shot",
        "validator-guided-remediator",
    ]
    assert result["compose_files"]["airgapped-3arm.compose.yaml"]["mcp_servers"] == {
        "formal-cbmc-lldb-crs": ["verify_mcp"]
    }
    assert result["compose_files"]["meta-ai-muse-3arm.compose.yaml"]["mcp_servers"] == {
        "muse-formal-cbmc-lldb-crs": ["verify_mcp"]
    }
    assert (
        "meta-muse-spark-1.3"
        in result["compose_files"]["meta-ai-muse-3arm.compose.yaml"]["available_models"]
    )
    assert result["mcp_registry"]["verify_mcp"]["requires_source"] is True
    assert result["mcp_registry"]["verify_mcp"]["requires_build_artifacts"] is True

    # Also execute upstream's own `.venv` LLM.validate_required_llms() directly when present
    up_py = upstream_root / ".venv" / "bin" / "python"
    if up_py.is_file():
        probe = "\n".join(
            [
                "import sys",
                "from pathlib import Path",
                "from types import SimpleNamespace",
                f"sys.path.insert(0, {str(upstream_root)!r})",
                "from oss_crs.src.config.crs import CRSConfig",
                "from oss_crs.src.config.crs_compose import CRSComposeConfig",
                "from oss_crs.src.llm import LLM",
                "crs = CRSConfig.from_yaml_file(Path('oss-crs/crs.yaml'))",
                "for p in (",
                "    'crs/compose/standalone.compose.yaml',",
                "    'crs/compose/ensemble-compare.compose.yaml',",
                "    'crs/compose/airgapped-3arm.compose.yaml',",
                "    'crs/compose/meta-ai-muse-3arm.compose.yaml',",
                "):",
                "    comp = CRSComposeConfig.from_yaml_file(Path(p))",
                "    res = LLM(comp.llm_config).validate_required_llms([SimpleNamespace(config=crs)])",
                "    assert res.success, f'{p}: {res.error}'",
                "print('UPSTREAM_LLM_CHECK_OK')",
            ]
        )
        proc = subprocess.run(
            [str(up_py), "-c", probe],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=20,
            check=True,
        )
        assert "UPSTREAM_LLM_CHECK_OK" in proc.stdout
