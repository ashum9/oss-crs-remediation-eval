# Technical Audit of `ossf/oss-crs` (HEAD `39592dc`) & Ecosystem Components

This document records verified, source-backed findings from auditing `ossf/oss-crs` at `main` HEAD `39592dc` (`docs: update CRS definition on website homepage`), remote branch `feat/bug-candidate-interface` (`e7043e18d6`), `ossf/oss-crs-actions` (`6a7fa9d004`), and Team Atlanta's `crs-vincent` (`44707f6f3b`) and `crs-patch-ensemble` (`a95e7538e1`), alongside executing `ossf/oss-crs`'s local verification suite (`uv run verify`).

---

## 1. Local Verification Baseline (Apple Silicon macOS `arm64`)

Without a local Docker daemon, `ossf/oss-crs`'s Python lint, type-check, and unit-test suite runs cleanly on macOS `arm64`:
- `ruff check oss_crs oss-crs-infra libCRS` — **PASS**
- `ruff format --check oss_crs oss-crs-infra libCRS` — **PASS**
- `pyright oss_crs/src libCRS/libCRS oss-crs-infra` — **PASS** (`0 errors, 0 warnings`)
- `pytest -m "not integration" oss_crs` — **817 passed** (`29` integration tests deselected)
- `pytest -m "not integration" -o pythonpath=libCRS libCRS/tests` — **31 passed**

Containerized execution (`prepare`, `build-target`, `run`) requires a Docker daemon (on Linux x86\_64 `uv run oss-crs setup` configures cgroup v2 `cpuset`/`memory` delegation; on macOS, cgroup setup is skipped per `docs/videos/01-setup.mp4` and Docker Desktop + Rosetta is used).

---

## 2. Verified Codebase Bugs, Maintainer Context & Architectural Gaps

### Finding 1: `builder-sidecar` Never Populates `test_skipped` (Addressed by PR `#595`)
- **Locations (`39592dc`):** `oss-crs-infra/builder-sidecar/run_tests.sh:16-19`, `docker_ops.py:472-511`, `server.py:136-139, 408-433`, `oss_crs/tests/unit/test_builder_sidecar_logging.py:152-155`.
- **Root Cause:** `run_tests.sh` exits `0` printing `"No test script found (checked /src/run_tests.sh, /src/test.sh, $OSS_CRS_PROJ_PATH/test.sh)"` on testless targets. `server.py:138` reads `bool(result.get("test_skipped"))`, yet neither `docker_ops.run_ephemeral_test()` nor `_handle_test()` ever populates `test_skipped`, writing `{"test_passed": true, "skipped": false}` to `libcrs-sidecar-metrics.jsonl`.
- **Upstream Status & Credit:** Open PR [`ossf/oss-crs#595`](https://github.com/ossf/oss-crs/pull/595) by `@debuman` cleanly fixes this via a per-invocation `0622` temp marker passed as `$1` (avoiding stale sentinel collisions across reused `rebuild_id` slots and non-root UIDs). Our evaluation harness (`audit_oss_crs_run_telemetry` and Stage-0..4 validator) independently enforces non-skipped test verification and flags silent-skip anomalies so testless runs cannot inflate pass rates even before `#595` merges.

### Finding 2: `Team-Atlanta/crs-vincent` Runtime Debugger Hook Is an Unimplemented Stub
- **Locations (`44707f6f3b`):**
  - `crete/framework/agent/services/vincent/nodes/requests/models.py:10-11` (`LLMRequestType.RUNTIME_VALUE = "value"`, `SHELL = "shell"`)
  - `crete/framework/agent/services/vincent/nodes/requests/request_handler.py:73-76, 100-103`
  - `crete/framework/agent/services/vincent/nodes/requests/handlers/runtime_value_handler.py:11-16`
- **Evidence:** `RuntimeValueRequestHandler.handle_request()` literally returns `""` (with `# @TODO: This class will handle debugger-related requests.`), and `ActionRequestHandler` is also an empty `return ""` stub.
- **Concrete Implementation in This Repo:** `real_cves.py:collect_lldb_crash_slice()` and `mcp/verify_mcp/server.py:lldb_crash_slice` execute crashing ASan/UBSan binaries under non-blocking batch `lldb` (`thread backtrace` + `frame variable` + `up`), capturing live runtime local values on `6/6` pinned C CVEs and dynamically auto-discovering crashing source lines on `5/6` targets without relying on static line hints.

### Finding 3: `Team-Atlanta/crs-patch-ensemble` Has Breaking API Drift vs `main` (`39592dc`)
- **Locations (`a95e7538e1`):** `oss-crs/crs.yaml:15-17, 27-29`, `patcher.py:32, 51, 202-208, 229, 321-345, 379`.
- **Evidence:** References removed `snapshot: true` / `run_snapshot: true` / `inc-builder-asan`, invokes removed `crs.run_test(...)`, swaps `response_dir` and `rebuild_id` in `crs.run_pov(..., "base", ...)`, reads legacy `build_id`/`pov_stderr.log`, lacks `test_skipped` awareness, lacks canonical patch deduplication, and indexes `LABELS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"` (raising `IndexError` past 26 patches). This directly motivates standalone `#648` `patch-validation` + `patch-selection` modules with typed JSON contracts.

### Finding 4: Unimplemented Validation & Telemetry Loss on `main` (`39592dc`)
- **`CRS.__is_supported_target()` (`oss_crs/src/crs.py:472-474`):** Unconditionally returns `True`, so `supported_target` language/sanitizer/arch constraints are never enforced before build launch.
- **`MetaSidecarStats` (`oss_crs/src/crs_compose.py:2230-2263`):** Aggregates only raw counts (`patch_builds`, `patch_tests`, `pov_runs`), discarding `build_success`, `test_passed`, `skipped`, `crash`, and `timeout` fields logged in `libcrs-sidecar-metrics.jsonl`.
- **`oss_crs_handler.sh` (`oss-crs-infra/builder-sidecar/oss_crs_handler.sh:34-49`):** Cascades `git apply` -> `git apply -C1` -> `patch -p1 --fuzz=3` directly onto `/src` without static anti-cheat gating (`tests/`, `pov_*.c`, `run_tests.sh`, `no_sanitize`, `#define NDEBUG`, `#undef assert`, symlinks).
- **`registry/` (`46` YAMLs @ `39592dc`):** `44` remote entries across `36` unique repos + `2` local test fixtures (`builder-sidecar-full`/`lite`, also flagged in PR `#626`) + `1` duplicate name (`test-local.yaml` duplicates `crs-libfuzzer`). **`0/44` remote refs are SHA-pinned**, **`0/46` declare `#648` typed record contracts**, and **`registry/mcp/` does not exist on `main` (`0` built-in MCP servers)** despite full `MCPRegistry` wiring in `oss_crs/src/config/mcp.py`.

### Finding 5: `feat/bug-candidate-interface` (`e7043e18d6`, Issue `#310`) SARIF Alignment & `submit.py` Quirk
- **Locations:** `feat/bug-candidate-interface` `libCRS/libCRS/bug_candidate.py` & `sarif.py` vs `main` `libCRS/libCRS/submit.py:132,168`.
- **Evidence:** The SQLite `bug-candidate` store (`index.sqlite`, 8 tables, facts-only derived status `"new" | "pov_generated"`) lives on unmerged branch `feat/bug-candidate-interface`. On `main`, `submit.py:168` preserves only `file_path.suffix` (renaming `*.sarif.json` -> `<md5>.json`, which `parse_sarif_dir` skips). Our `sarif_export.py` aligns with every `#310` field (`correlationGuid`, `guid`, `originalUriBaseIds`, `versionControlProvenance`, `partialFingerprints`, `logicalLocations`, `properties`) and deterministically bridges `#310` SARIF into `#648` `finding` + `defect` records.

### Finding 6: Setup & Docs Drift (`oss-crs setup`, `docs/setup.md`, `ossf/oss-crs-actions`)
- Comparing `oss_crs/src/cli/setup.py` against Laura Guazzelli's `docs/videos/01-setup.mp4`: `docs/setup.md` omits Phase 1 (LLM proxy configuration) and the macOS cgroup v2 disclaimer shown in the video, while `setup.py:416,458` hardcodes `auto_confirm=False` on proxy prompts despite `-y/--yes`.
- `docs/config/llm.md:76,83` uses `localhost` inside LiteLLM container config, and `oss-crs-litellm` does not set `extra_hosts: host.docker.internal:host-gateway` on Linux (requiring Docker bridge `172.17.0.1` on Linux vs `host.docker.internal` on macOS).
- `ossf/oss-crs-actions` (`6a7fa9d004`) currently pins `OSS_CRS_REF` 131 commits behind `main`, defaults to `:latest`, has zero git tags, discards `run_rc`, and bundles only `crs-bug-finding-claude-code` (`0` patch-validation workflows).
- **Standalone 7-Tool Reference Server Delivered:** [`registry/mcp/verify_mcp.yaml`](../registry/mcp/verify_mcp.yaml) and [`mcp/verify_mcp/server.py`](../mcp/verify_mcp/server.py) provide a hardened, pure-stdlib-standalone Streamable HTTP MCP server (`lldb_crash_slice`, `cbmc_verify`, `verify_patch_integrity`, `export_issue_310_sarif`, `check_test_identity`, `emit_coordinator_verdict`, `clang_static_analyze`) validated directly against upstream `MCPRegistry`, `CRSConfig`, `CRSComposeConfig`, and `LLM.validate_required_llms()`.
