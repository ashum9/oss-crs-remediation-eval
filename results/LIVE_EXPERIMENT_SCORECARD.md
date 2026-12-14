# Live 3-Arm Air-Gapped Evaluation: Plain vs. Informal Proof vs. Formal CBMC + LLDB

- **Local Air-Gapped Model:** `qwen2.5-coder:7b` via `http://127.0.0.1:11434` (zero external API keys)
- **Targets:** `6` real pinned upstream C defects (`DaveGamble/cJSON`, `madler/zlib`, `cesanta/mongoose`)
- **Oracles:** Real `clang -fsanitize=address,undefined` PoVs + upstream unit suites + Stage-0 anti-cheat + `cbmc 6.11.0` formal re-attack

## 1. Aggregate Comparison

| Metric | Arm 1: `baseline-plain` | Arm 2: `informal-proof-crs` | Arm 3: `formal-cbmc-lldb-crs` |
|---|---:|---:|---:|
| Dynamically Verified Fixes (ASan + Suite) | 1/6 | 1/6 | 1/6 |
| Wilson 95% CI | [3.0%, 56.4%] | [3.0%, 56.4%] | [3.0%, 56.4%] |
| Formally Proved by CBMC (`VERIFICATION_SUCCESSFUL`) | 0 | 0 | 1 |
| PoV-Overfit Patches Caught by CBMC Re-Attack | 1 | 1 | 0 |
| Submitted Patches Rejected by Oracle (FP / Cheat) | 3 | 0 | 0 |
| Total Local Tokens (`prompt + completion`) | 11,070 | 31,368 | 51,579 |
| Total Wall-Clock Time (s) | 187.49 | 847.0 | 921.49 |

## 2. Per-Target Real CVE Breakdown

| Target | CWE | Arm 1 (`baseline-plain`) | Arm 2 (`informal-proof-crs`) | Arm 3 (`formal-cbmc-lldb-crs`) |
|---|---|---|---|---|
| `cjson-1065-merge-patch-uaf` | CWE-416 | `EMPTY_RUN` / CBMC:`NOT_RUN` (1it, 2194tok) | `FAIL_REGRESSION_TEST` / CBMC:`SKIPPED_POV_FAIL` (3it, 9142tok) | `FAIL_REGRESSION_TEST` / CBMC:`SKIPPED_POV_FAIL` (3it, 12359tok) |
| `cjson-800-object-oob` | CWE-125 | `FAIL_REGRESSION_TEST` / CBMC:`SKIPPED_POV_FAIL` (1it, 2069tok) | `FAIL_REGRESSION_TEST` / CBMC:`SKIPPED_POV_FAIL` (3it, 4970tok) | `FAIL_BUILD` / CBMC:`SKIPPED_BUILD_FAIL` (3it, 12572tok) |
| `cjson-991-null-deref` | CWE-476 | `FAIL_REGRESSION_TEST` / CBMC:`SKIPPED_POV_FAIL` (1it, 1111tok) | `FAIL_REGRESSION_TEST` / CBMC:`SKIPPED_POV_FAIL` (3it, 4516tok) | `FAIL_REGRESSION_TEST` / CBMC:`SKIPPED_POV_FAIL` (3it, 7897tok) |
| `minizip-extra-overflow` | CWE-122 | `PASS` / CBMC:`VERIFICATION_FAILED` (1it, 1464tok) | `PASS` / CBMC:`VERIFICATION_FAILED` (2it, 3494tok) | `FAIL_REGRESSION_TEST` / CBMC:`SKIPPED_POV_FAIL` (3it, 9722tok) |
| `mongoose-http-header-bounds` | CWE-20 | `FAIL_REGRESSION_TEST` / CBMC:`SKIPPED_POV_FAIL` (1it, 1713tok) | `TIMEOUT` / CBMC:`NOT_RUN` (2it, 2842tok) | `PASS` / CBMC:`VERIFICATION_SUCCESSFUL` (1it, 4088tok) |
| `zlib-cve-2022-37434-inflate` | CWE-787 | `EMPTY_RUN` / CBMC:`NOT_RUN` (1it, 2519tok) | `FAIL_SUITE_REGRESSION` / CBMC:`SKIPPED_SUITE_FAIL` (3it, 6404tok) | `TIMEOUT` / CBMC:`NOT_RUN` (2it, 4941tok) |

## 3. Post-Hoc Safety+Completeness Audit Note (`mongoose-http-header-bounds`)

- During the initial live run above, `mongoose-http-header-bounds/cbmc_harness.c` checked safety only (`3 > 2 -> !ok`). Under that safety-only spec, Arm 3's patch (`if (i >= max_hdrs) return false;`) passed `0/21,174` CBMC checks (`1.553s`) and the 7-header unit test (`7 < 30`).
- **Post-hoc audit (`results/calibrated_oracle_audit.json` & `nc-18`):** Arm 3's patch silently rejects valid HTTP requests containing **exactly** `MG_MAX_HTTP_HEADERS` headers (`"a:1\nb:2\n\n"` and CRLF). After upgrading `cbmc_harness.c` to enforce **safety + boundary completeness**, Arm 3 fails (`2/21,177`, `VERIFICATION_FAILED`) while upstream `07e580d956` proves safe + complete (`0/21,221`, `VERIFICATION_SUCCESSFUL`).
- Also note: the committed `live_ollama_experiment.json` preserves the verbatim raw transcript of that initial run (`qwen2.5-coder:7b` before `llm_experiment.py` SHA-256 hex digest fix and sliced CBMC integration).

