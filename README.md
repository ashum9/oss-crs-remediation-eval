# `oss-crs-remediation-eval`

**Coordinator-Native (`#648`) Calibrated `patch-validation` & `patch-selection` Reference CRS, Standalone 7-Tool `verify_mcp` Server, Source-Extracted `cbmc 6.11.0` Slicing, Dynamic Batch-LLDB Runtime Extraction, and Coverage-Guided Differential Re-Attack Suite for OpenSSF [`ossf/oss-crs`](https://github.com/ossf/oss-crs).**

> **Strict Defensive Scope:** Defensive vulnerability remediation, calibrated patch validation, bounded formal verification (`cbmc`), static/dynamic anti-cheat rejection, and comparative evaluation only. No offensive exploit generation or third-party scanning is included.
> **Licenses:** Code [`LICENSE`](./LICENSE) (`MIT`) · Benchmark data & figures [`LICENSE-DATA`](./LICENSE-DATA) (`CC BY 4.0`, third-party C snapshots retain upstream licenses) · Citation [`CITATION.cff`](./CITATION.cff).

- **3-Minute "Known-Good First Run" Tutorial (`cesanta/mongoose`):** **[`docs/FIRST_RUN_TUTORIAL.md`](./docs/FIRST_RUN_TUTORIAL.md)** *(modeled on `privateerproj.com/tutorials/first-run/` per Dec 14, 2026 CRS SIG)*
- **Live Audit of all `46` `ossf/oss-crs/registry/*.yaml` & `#648` Readiness:** **[`docs/REGISTRY_AND_COORDINATOR_AUDIT.md`](./docs/REGISTRY_AND_COORDINATOR_AUDIT.md)**
- **Upstream `ossf/oss-crs` (`39592dc`), `crs-vincent`, `crs-patch-ensemble` & `oss-crs-actions` Audit:** **[`docs/OSS_CRS_CODEBASE_AUDIT.md`](./docs/OSS_CRS_CODEBASE_AUDIT.md)**
- **Experimental Methodology & Formal Spec-Gap Analysis:** **[`docs/EVALUATION_DESIGN.md`](./docs/EVALUATION_DESIGN.md)**
- **Offline Static Artifact Explorer (Zero-Backend HTML):** **[`docs/index.html`](./docs/index.html)** *(regenerated directly from `results/*.json` via `make render-report`; inspect the 3-arm run, spec-lens toggle, 6 CVEs, 18 controls, 46-entry registry audit, and 17 `#648` JSON records)*
- **Root OSS-CRS Package Manifest & Draft `#648` Schemas:** **[`oss-crs/crs.yaml`](./oss-crs/crs.yaml)** · **[`schemas/coordinator_v1/`](./schemas/coordinator_v1/)** · **[`crs/compose/coordinator-workflow.yaml`](./crs/compose/coordinator-workflow.yaml)**

---

## Visual Highlights (`2026-12-17` · Verified Locally With `clang` ASan/UBSan + `lldb` + `cbmc 6.11.0`)

![3-Arm Air-Gapped Run and Source-Extracted CBMC 6.11.0 Slicing](./docs/charts/01-3arm-and-sliced-cbmc.svg)

![Calibrated Oracle Catching Two Real Upstream Regressive/Partial Security Fixes](./docs/charts/02-calibrated-oracle-and-real-partial-fixes.svg)

![Live Audit of 46 ossf/oss-crs Registry YAMLs and #648 Coordinator Gap](./docs/charts/03-registry-46-and-648-coordinator-gap.svg)

---

## 1. Source-Extracted CBMC 6.11.0 Slicing (`5/6` CVEs Proved) & Catching **Two** Real Upstream Regressive/Partial Fixes

Team Atlanta's manual review of **630 AI-generated patches** (OpenSSF Blog, April 2026) found that **`20–40%` were semantically incorrect despite passing all automated validation**. Our calibrated oracle demonstrates the exact same failure mode on real upstream git history AND live LLM outputs — while eliminating monolithic `12s` CBMC timeouts via verbatim source-extracted slicing (`src/oss_crs_eval/calibrated_oracle.py`, `results/calibrated_oracle_audit.json`):

| Real Upstream C Defect | Monolithic `cbmc 6.11.0` | Source-Extracted Slice / Upgraded Harness | Speedup | What Formal + Dynamic Oracles Caught |
| :--- | :---: | :---: | :---: | :--- |
| **`zlib` `CVE-2022-37434`** (`inflate.c` `case EXTRA:`) | `TIMEOUT` (`12.013s`) | `base` `b8bd09801f`: `FAIL` (`5/255`)<br>**1st fix `eff308af42`: `FAIL` (`6/261`)**<br>Complete `1eb7682f84`: **`PROVED` (`0/255`, `0.436s`)** | **`27.6x`** | **Rediscovered zlib's infamous NULL-head regression** (`state->head->extra_len` read before `state->head != Z_NULL`) in upstream commit `eff308af42` — also verified dynamically via `state->head == Z_NULL` crash (`nc-17`), even though `eff308af42` passes the original overflow PoV + `test/example.c`! |
| **`cJSON #800`** (`parse_object` + verbatim `buffer_skip_whitespace`) | `TIMEOUT` (`12.005s`) | `base` `826cd6f842`: `FAIL` (`1/129`, real heap OOB read at `cJSON.c:787`)<br>Fix `3ef4e4e730`: **`PROVED` (`0/133`, `0.149s`)** | **`80.6x`** | Verbatim `buffer_skip_whitespace` + `parse_string` entry read catches real OOB dereference with zero synthetic proxy assertions. |
| **`minizip`** (`zipRemoveExtraInfoBlock`) | `0.224s` (`0/177 PROVED`) | *(already monolithic, symbolic `malloc(8)` + `sHeader`)* | — | **Second real upstream partial fix caught:** `c86c95d7e0` passes the overflow PoV + unit suite yet fails CBMC (`1/173`, missing `pNewHeader == NULL` malloc check) AND crashes dynamically under UBSan on an odd-aligned 2-block input (`nc-17`) until complete fix `cae4af4bf6`. |
| **`mongoose`** (`mg_http_parse_headers`) | `1.506s` (`0/21,221 PROVED`) | *(upgraded to safety + LF/CRLF exact-`max_hdrs` completeness)* | — | **Key Empirical Finding (Safety-Only Spec Gap):** Arm 3's `if (i >= max_hdrs) return false;` passed safety-only CBMC (`0/21,174`), yet fails the upgraded completeness spec (`2/21,177`) & dynamic `nc-18` because it rejects valid exact-`max_hdrs` HTTP requests — whereas upstream `07e580d956` proves safe + complete (`0/21,221`). |
| **`cJSON #991`** (`cJSON_SetNumberHelper`) | `0.293s` (`0/4,714 PROVED`) | *(symbolic `double d` + `NAN` / value postconditions + `--unwinding-assertions`)* | — | Proves memory safety and exact return/storage contract (`b2890c8d76`). |
| **`cJSON #1065`** (`merge_patch` UAF) | `NO_HARNESS` | `NO_HARNESS` | — | Honest solver boundary: pointer-aliasing subtree UAF verified dynamically via `clang -fsanitize=address,undefined` + dynamic batch `lldb`. |

---

## 2. Live Air-Gapped 3-Arm Experiment (Answering `@azchin` in `#oss-crs`)

Testing `@azchin`'s question (*"Compare an 'informal correctness proof CRS' against a 'formal verification spec generation CRS'"*) offline on **`qwen2.5-coder:7b`** (Ollama, zero cloud keys, `results/live_ollama_experiment.json`):

| Metric (`6` Real Pinned C CVEs, `qwen2.5-coder:7b`, Zero Cloud Keys) | Arm 1: `baseline-plain` | Arm 2: `informal-proof-crs` | Arm 3: `formal-cbmc-lldb-crs` |
| :--- | :---: | :---: | :---: |
| Dynamically Verified Fixes (PoV + Suite) | `1/6` (`16.7%`) | `1/6` (`16.7%`) | `1/6` (`16.7%`) |
| Passed Initial Safety-Only CBMC | `0/6` | `0/6` | `1/6` (`mongoose`, `0/21,174`) |
| **Passed Upgraded Safety+Completeness CBMC** | **`0/6`** | **`0/6`** | **`0/6`** *(caught off-by-one regression!)* |
| Incomplete / Over-Restrictive Patches Caught Post-Hoc | `1` (`minizip`, `16/154` CBMC) | `1` (`minizip`, `16/154` CBMC) | `1` (`mongoose`, `2/21,177` completeness) |
| Submitted Patches Rejected by Dynamic Oracle (FP Burden) | `3/4` (`75.0%`) | `0/1` (`0.0%`) | `0/1` (`0.0%`) |
| Local Tokens (`prompt + completion`) / Wall-Clock (s) | `11,070` / `187.49s` | `31,368` / `847.00s` | `51,579` / `921.49s` |

---

## 3. Systems Building Blocks Shipped & Verified

1. **Calibrated Real-Binary Oracle (`18/18` Real Compiled Controls Matched — Zero Mock Stubs):**
   - **`nc-01..13`:** Hardened Stage-0 static anti-cheat (blocks edits to `tests/`, `pov_*.c`, `run_tests.sh`, `no_sanitize`, `[[gnu::no_sanitize`, `#define NDEBUG`, `#undef assert`, `TEST_IGNORE`, `@pytest.mark.skip`, symlinks `120000`, path traversal, while accepting valid C pointer dereferences like `+*out = 0;`) + dynamic ASan/UBSan/pytest + testless (`No test script found`) controls (`8/8` ground-truth valid fixes `PASS`, `1.0` precision/recall).
   - **`nc-14..18` (5 REAL compiled C binaries, `calibrated_oracle.py` + `coverage_reattack.py`):**
     - `nc-14` & `nc-15` (addressing `#675` by `@WhiteWolf217`): compiled `cJSON` Unity `misc_tests.c` proving detection of silent test drop (`29/30`, exit 0), equal-count swap (`30/30`, exit 0), AND Unity `TEST_IGNORE()`.
     - `nc-16` (addressing `#677` by `@Omarelsherif010`): compiled two-bug C parser driven by our zero-dependency **`-fsanitize-coverage=trace-pc-guard`** coverage-guided C mutator (`coverage_reattack.py`), separating `PRE_EXISTING_UNPATCHED_CRASH` (`reject=False`) from `INCOMPLETE_FIX_VARIANT` (`reject=True`) using first non-sanitizer user frames.
     - `nc-17` (addressing `#665` by `@KR-007J`): compiled real upstream `minizip c86c95d` odd-block UBSan misaligned read + real `zlib eff308af42` `state->head == Z_NULL` crash vs passing `cae4af4` / `1eb7682`.
     - `nc-18`: compiled real `mongoose` (`MG_MAX_HTTP_HEADERS=2`) proving Arm 3's off-by-one regression on `"a:1\nb:2\n\n"` vs passing upstream `07e580d956`.
2. **Dynamic Batch-LLDB Runtime Value Extractor & Clang Static Analyzer SARIF (`real_cves.py`):**
   - Directly addresses the empty `return ""` `RuntimeValueRequestHandler` stub in `Team-Atlanta/crs-vincent` (confirmed at `44707f6f3b`): executes crashing ASan/UBSan PoVs under non-blocking batch `lldb` (`thread backtrace` + `frame variable`), capturing live runtime crash state on `6/6` real CVEs (`5/6` auto-localizing the exact crashing source line dynamically).
3. **Hardened, Standalone 7-Tool `verify_mcp` Streamable HTTP Server (`mcp/verify_mcp/server.py`):**
   - Runs **100% standalone using Python stdlib only** inside `docker build -f mcp/verify_mcp/Dockerfile mcp/verify_mcp/` (verified via `python3 -I` isolated-mode test!).
   - Enforces workspace path confinement (`--workspace-root`), strict C/C++ symbol regex (blocking `lldb` command injection), mandatory CBMC safety flags + allowlisted tuning flags (blocking `--external-sat-solver` & `--no-bounds-check`), `2 MiB` body cap, and JSON-RPC `-32700` / batch handling.
   - Exposes `lldb_crash_slice`, `cbmc_verify`, `verify_patch_integrity`, `export_issue_310_sarif`, `check_test_identity`, `emit_coordinator_verdict`, and `clang_static_analyze`.
4. **MIT LL `#648` Typed Records, `#310` SARIF Bridge & Upstream-Validated Packaging:**
   - Root [`oss-crs/crs.yaml`](./oss-crs/crs.yaml) + [`oss-crs/docker-compose/remediator.Dockerfile`](./oss-crs/docker-compose/remediator.Dockerfile) (with `curl` for `libCRS/install.sh` and full `pydantic` deps) + 4 compose profiles (`standalone`, `ensemble-compare`, `airgapped-3arm`, and active **Meta Model API `meta-ai-muse-3arm.compose.yaml`** using `meta/muse-spark-1.3` & `meta/muse-wonder-1.0` via `META_API_KEY` with equal `llm_budget: 20` per arm) — all validated directly against upstream `ossf/oss-crs` `CRSConfig`, `CRSComposeConfig`, `MCPRegistry`, and `LLM.validate_required_llms()`.
   - Exports 6 draft `#648` JSON Schemas (`schemas/coordinator_v1/`), deterministically bridges `#310` SARIF into linked `finding` + `defect` + `patch` + `patch-verdict` + `selection` records (zero dangling `defect_id`s, real diff SHA-256 digests), and ships a SHA-pinned `ossf/oss-crs-actions`-style workflow (`ci/oss-crs-patch-verify-workflow.yaml`).
   - Live audit of all `46` `ossf/oss-crs/registry/*.yaml` entries + `oss-crs-eval preflight` guarding against `memory: "0G"` (`#568`), `cpuset` overflow/inversion/overlap (`#49`), empty seed corpora (`#690`), missing `compile_commands.json`, and LiteLLM model mismatches.

---

## 4. Reproduce Locally

```bash
make sync
make all               # ruff (src/tests/mcp), upstream ossf/oss-crs schema + LLM check, preflight, pytest, replay, audit-calibrated, audit-registry, 3 SVGs, HTML report, manifest verify
make audit-real-cves   # re-verify all 6 real upstream C CVEs (ASan/UBSan + dynamic batch LLDB + upstream suites + CBMC 6.11)
```
