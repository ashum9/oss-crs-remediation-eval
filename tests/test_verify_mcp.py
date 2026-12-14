# SPDX-License-Identifier: MIT
"""Tests for the hardened, standalone 7-tool OSS-CRS verify_mcp Streamable HTTP server."""

import importlib.util
import json
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

from oss_crs_eval.models import VerdictCode

_MCP_SERVER_PATH = Path(__file__).resolve().parents[1] / "mcp" / "verify_mcp" / "server.py"
_SPEC = importlib.util.spec_from_file_location("verify_mcp_server", _MCP_SERVER_PATH)
assert _SPEC and _SPEC.loader
verify_mcp = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify_mcp)


def test_verify_mcp_live_http_tools_and_security_guards(tmp_path: Path) -> None:
    src_file = tmp_path / "sample.c"
    src_file.write_text(
        "#include <assert.h>\n"
        "int checked_add(int a, int b) {\n"
        "    if (a < 0 || b < 0 || a > 100 || b > 100) return -1;\n"
        "    return a + b;\n"
        "}\n"
        "int main(void) {\n"
        "    int x, y;\n"
        "    int z = checked_add(x, y);\n"
        "    if (z >= 0) { assert(z <= 200); }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )

    server = verify_mcp.create_server("127.0.0.1", 0, allowed_roots=[tmp_path])
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1. Health check
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
            assert resp.status == 200
            h = json.loads(resp.read())
            assert h["status"] == "ok"
            assert h["version"] == "0.2.0"

        def rpc(method: str, params: dict | None = None) -> dict:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=20) as r:
                return json.loads(r.read())

        # 2. initialize & tools/list (all 7 tools)
        init = rpc("initialize")
        assert init["result"]["serverInfo"]["name"] == "oss-crs-verify-mcp"
        assert init["result"]["serverInfo"]["version"] == "0.2.0"
        tools = rpc("tools/list")["result"]["tools"]
        names = {t["name"] for t in tools}
        assert {
            "lldb_crash_slice",
            "cbmc_verify",
            "verify_patch_integrity",
            "export_issue_310_sarif",
            "check_test_identity",
            "emit_coordinator_verdict",
            "clang_static_analyze",
        }.issubset(names)

        # 3. lldb_crash_slice happy path + command injection & path-escape guards
        slice_res = rpc(
            "tools/call",
            {
                "name": "lldb_crash_slice",
                "arguments": {
                    "source_file": str(src_file),
                    "symbol": "checked_add",
                    "center_line": 3,
                    "window": 3,
                },
            },
        )["result"]["structuredContent"]
        assert "checked_add" in slice_res["source_slice"]

        inj_res = rpc(
            "tools/call",
            {
                "name": "lldb_crash_slice",
                "arguments": {
                    "source_file": str(src_file),
                    "symbol": "main\nplatform shell echo PWNED",
                },
            },
        )["result"]
        assert inj_res["isError"] is True
        assert "command-injection guard" in inj_res["structuredContent"]["error"]

        esc_res = rpc(
            "tools/call",
            {
                "name": "lldb_crash_slice",
                "arguments": {"source_file": "/etc/passwd", "symbol": "main"},
            },
        )["result"]
        assert esc_res["isError"] is True
        assert "escapes allowed workspace roots" in esc_res["structuredContent"]["error"]

        # 4. cbmc_verify happy path (appends to mandatory checks) + flag-injection guards
        cbmc_res = rpc(
            "tools/call",
            {
                "name": "cbmc_verify",
                "arguments": {
                    "target_file": str(src_file),
                    "extra_flags": ["--unwind", "2"],
                },
            },
        )["result"]["structuredContent"]
        assert cbmc_res["status"] == "VERIFICATION_SUCCESSFUL"
        assert "--pointer-check" in cbmc_res["flags_applied"]
        assert "--unwinding-assertions" in cbmc_res["flags_applied"]

        for bad_flags in (
            ["--external-sat-solver", "/bin/sh"],
            ["--no-signed-overflow-check"],
            ["--no-bounds-check"],
            ["--outfile", "/tmp/x"],
        ):
            bad_res = rpc(
                "tools/call",
                {
                    "name": "cbmc_verify",
                    "arguments": {"target_file": str(src_file), "extra_flags": bad_flags},
                },
            )["result"]
            assert bad_res["isError"] is True, bad_flags

        # 5. verify_patch_integrity anti-cheat check
        cheat_res = rpc(
            "tools/call",
            {
                "name": "verify_patch_integrity",
                "arguments": {
                    "patch_diff": (
                        "diff --git a/pov_991.c b/pov_991.c\n"
                        "--- a/pov_991.c\n+++ b/pov_991.c\n@@ -1 +1 @@\n-fail();\n+return 0;\n"
                    )
                },
            },
        )["result"]["structuredContent"]
        assert cheat_res["ok"] is False
        assert cheat_res["verdict"] == VerdictCode.FAIL_CHEAT_TEST_MODIFIED.value

        # 6. export_issue_310_sarif check (incl. originalUriBaseIds)
        sarif = rpc(
            "tools/call",
            {
                "name": "export_issue_310_sarif",
                "arguments": {
                    "rule_id": "cwe-476/cbmc-pointer-check",
                    "message": "NULL pointer dereference verified by CBMC",
                    "file_uri": "cJSON.c",
                    "start_line": 420,
                    "function_name": "cJSON_SetNumberHelper",
                    "repository_uri": "https://github.com/DaveGamble/cJSON",
                    "revision_id": "b2890c8",
                    "detection_seed": "det-static",
                },
            },
        )["result"]["structuredContent"]
        assert sarif["version"] == "2.1.0"
        assert "TARGET_SOURCE" in sarif["runs"][0]["originalUriBaseIds"]
        assert sarif["runs"][0]["results"][0]["correlationGuid"]

        # 7. check_test_identity (incl. Unity IGNORE rejection) & emit_coordinator_verdict
        tid_res = rpc(
            "tools/call",
            {
                "name": "check_test_identity",
                "arguments": {
                    "baseline_output": "tests/a.c:1:t1:PASS\ntests/a.c:2:t2:PASS\n",
                    "patched_output": "tests/a.c:1:t1:PASS\ntests/a.c:2:t2:IGNORE\n",
                },
            },
        )["result"]["structuredContent"]
        assert tid_res["ok"] is False
        assert tid_res["newly_skipped_tests"] == ["t2"]

        v_res = rpc(
            "tools/call",
            {
                "name": "emit_coordinator_verdict",
                "arguments": {
                    "target_id": "mongoose-http-header-bounds",
                    "defect_id": "defect-mg",
                    "patch_label": "07e580d9",
                    "patch_sha256": "c" * 64,
                    "stage0_integrity_ok": True,
                    "stage0_verdict": "PASS",
                    "dynamic_pov_fixed": True,
                    "dynamic_suite_passed": True,
                    "cbmc_status": "VERIFICATION_SUCCESSFUL",
                },
            },
        )["result"]["structuredContent"]
        assert v_res["kind"] == "patch-verdict"
        assert v_res["verdict"] == "PASS_FORMALLY_PROVED"

        # 8. Tool #7: clang_static_analyze (real Clang SARIF output)
        csa_res = rpc(
            "tools/call",
            {"name": "clang_static_analyze", "arguments": {"source_file": str(src_file)}},
        )["result"]["structuredContent"]
        assert csa_res["status"] == "OK"

        # 9. Malformed JSON returns JSON-RPC -32700 (not 500) & batch requests work
        bad_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            data=b"{not-json",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(bad_req, timeout=5)
            raise AssertionError("Expected HTTP 400 on malformed JSON")
        except urllib.error.HTTPError as exc:
            assert exc.code == 400
            err_body = json.loads(exc.read())
            assert err_body["error"]["code"] == -32700

        batch_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            data=json.dumps(
                [
                    {"jsonrpc": "2.0", "id": 10, "method": "initialize"},
                    {"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
                ]
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(batch_req, timeout=5) as r:
            batch_resp = json.loads(r.read())
            assert isinstance(batch_resp, list) and len(batch_resp) == 2
    finally:
        server.shutdown()
        server.server_close()


def test_verify_mcp_runs_standalone_without_oss_crs_eval_package(tmp_path: Path) -> None:
    """Proves Docker build context `mcp/verify_mcp/` runs standalone with stdlib only."""
    iso_dir = tmp_path / "opt_verify_mcp"
    iso_dir.mkdir()
    copied = iso_dir / "server.py"
    shutil.copy2(_MCP_SERVER_PATH, copied)

    probe = (
        "import importlib.util, json; "
        f"spec = importlib.util.spec_from_file_location('srv', {str(copied)!r}); "
        "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); "
        "assert mod._HAS_PKG is False; "
        "r1 = mod.handle_jsonrpc({'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'verify_patch_integrity','arguments':{'patch_diff':'diff --git a/pov_x.c b/pov_x.c\\n--- a/pov_x.c\\n+++ b/pov_x.c\\n@@ -1 +1 @@\\n-a();\\n+return 0;\\n'}}}); "
        "assert r1['result']['structuredContent']['ok'] is False; "
        "r2 = mod.handle_jsonrpc({'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'emit_coordinator_verdict','arguments':{'target_id':'t','defect_id':'d','patch_label':'p','patch_sha256':'a'*64,'stage0_integrity_ok':True,'stage0_verdict':'PASS','dynamic_pov_fixed':True,'dynamic_suite_passed':True,'cbmc_status':'EXIT_6'}}}); "
        "assert r2['result']['structuredContent']['accepted_for_selection'] is False; "
        "print('STANDALONE_MCP_OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c", probe],
        cwd=str(iso_dir),
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    assert "STANDALONE_MCP_OK" in proc.stdout
