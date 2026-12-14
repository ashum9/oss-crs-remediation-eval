# SPDX-License-Identifier: MIT
"""Tests for the zero-dependency Daylight Explorer HTML generator."""

from __future__ import annotations

import json
import re
from pathlib import Path

from oss_crs_eval.report_html import generate_html_report


def test_generate_html_report_is_self_contained_and_clean(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    out = generate_html_report(repo_root, out_path=tmp_path / "index.html")
    html = out.read_text(encoding="utf-8")

    assert "__PAYLOAD__" not in html
    assert "__REPO__" not in html
    assert "/Users/" not in html
    assert "innerHTML" not in html
    assert "assets/system.css" in html
    assert 'id="cve-sheet"' in html

    m = re.search(
        r'<script id="eval-data" type="application/json">(.*?)</script>',
        html,
        flags=re.DOTALL,
    )
    assert m is not None
    data = json.loads(m.group(1))
    assert data["calibrated"]["cbmc_after"] == 5
    assert len(data["real_cves"]["targets"]) == 6
    assert len(data["controls"]) == 18
    assert all(c["matched"] for c in data["controls"])
    assert data["registry"]["total_yaml_files"] == 46
    assert len(data["records"]) == 17
    assert len(data["mcp_tools"]) == 7
    assert len(data["arch_nodes"]) == 5
