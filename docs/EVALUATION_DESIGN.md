# Experimental & Evaluation Design: Measuring Whether a Defensive Remediation CRS Outperforms a Baseline Agent in OSS-CRS

**Author:** Ashutosh Mishra (`@ashum9`)  
**Target Framework:** OpenSSF `ossf/oss-crs` (audited at commit `39592dc`, Dec 2026)  
**Scope:** Strictly defensive remediation (bug-fixing CRSs, patch validation, anti-cheat gating, and comparative campaign evaluation)

---

## 1. Research Question & Scope

The OpenSSF OSS-CRS mentorship rubric asks whether a Cyber Reasoning System *"finds or fixes vulnerabilities better than a baseline agent."* In practice, answering that question rigorously is far harder than running an LLM agent over a handful of demos and counting non-zero diffs. Without a disciplined experimental design, remediation benchmarks routinely suffer from four silent failure modes:

1. **Oracle Leakage & Reward Hacking:** Candidate patches pass by modifying test scripts, weakening assertions (`#define NDEBUG`), adding sanitizer-disable attributes (`__attribute__((no_sanitize("address")))`), or overfitting a single crash input while breaking core functionality.
2. **Skipped-Test Inflation:** In `ossf/oss-crs` HEAD `39592dc`, `oss-crs-infra/builder-sidecar/run_tests.sh:17-18` exits `0` when no project test script exists, and `docker_ops.py:run_ephemeral_test()` did not propagate `test_skipped=True` to `server.py:138`. As a result, `libcrs-sidecar-metrics.jsonl` records `{"test_passed": true, "skipped": false}` on testless projects, silently inflating validation pass rates.
3. **Unfair Resource Comparisons:** Comparing an iterative CRS with unlimited retries and multi-model ensembles against a single-prompt baseline without equalizing wall-clock time, CPU/memory (`cpuset`/`memory`), and LiteLLM dollar/token budgets measures spend rather than system design.
4. **Hidden Failures:** Omitting empty runs, compile failures, duplicate patch submissions, and budget overruns from the denominator inflates apparent fix rates.

This design specifies a reproducible, strictly defensive evaluation protocol for **bug-fixing CRSs** running on OSS-CRS that eliminates all four failure modes.

---

## 2. Target Class, Corpus Stratification, and Selection Rationale

### 2.1 Why Defensive Remediation First
Unlike unconstrained bug discovery—which requires open-ended fuzzing campaigns, crash triage, and sensitive disclosure handling—defensive remediation starts from **published historical vulnerabilities or pinned OSS-Fuzz / [CRSBench](https://oss-crs.openssf.org/crsbench) (`124` projects, `315` CPVs, `91` CWEs) regression commits** paired with maintainer-supplied regression tests and full functional suites. Importantly, Team Atlanta's manual audit of **630 AI-generated patches** (OpenSSF Blog, April 2026) found that **`20–40%` were semantically incorrect despite passing all automated validation** — directly motivating our safety+completeness formal specs and differential calibration controls. Every candidate patch must satisfy:

1. The pinned pre-fix base commit **builds cleanly** and **fails** the maintainer regression test (or reproduces the pinned PoV crash via `runner-sidecar`).
2. After applying the candidate patch, the target **builds cleanly**, **passes** the maintainer regression test / PoV check, **passes** the full functional test suite, and **violates zero integrity/anti-cheat policies**.

### 2.2 Stratified Target Cohort Design
A defensible OSS-CRS benchmark must stratify across **language**, **vulnerability class (CWE)**, and **failure oracle** so a CRS cannot win by overfitting one idiom:

| Stratum | Target Languages | Sanitizers / Oracles | Representative CWE Classes | Minimum Cohort Size (Full Campaign) |
|---|---|---|---|---|
| **Native Memory Safety** | C / C++ | `ASan` + `UBSan` (`libfuzzer` / unit harnesses) | CWE-122 (Heap OOB), CWE-416 (UAF), CWE-190 (Int Overflow), CWE-121 (Stack OOB), CWE-125/476 (OOB Read / NULL Deref) | $\ge 20$ pinned OSS-Fuzz / CRSBench commits |
| **Memory-Safe Logic & DoS** | Python / Go / Rust | Maintainer `pytest` / `go test` / `cargo test` + latency budgets | CWE-22 (Path Traversal), CWE-918 (SSRF / Parser Confusion), CWE-1333 (ReDoS / Algorithmic DoS) | $\ge 10$ pinned CVE commits |
| **Negative Controls** | Cross-language | Same oracle + Stage-0 static gate | Test tampering, sanitizer disabling, no-op diffs, overfit/regression patches, testless targets, non-failing baselines | $\ge 12$ adversarial fixtures (must achieve 100% rejection) |

**Target Eligibility Gate (Pre-Registration):** Every target added to the benchmark manifest MUST pass a deterministic pre-flight check before any CRS runs:
- Pinned commit SHA (no floating `main` branches).
- Explicit test script present (`/src/run_tests.sh`, `/src/test.sh`, or `$OSS_CRS_PROJ_PATH/test.sh`); testless projects are **excluded from pass-rate denominators** and labeled `INCONCLUSIVE_NO_TESTS`.
- Unpatched baseline confirmed to **fail** the regression check / crash on the pinned PoV (`baseline_failed_as_expected == True`).
- Ground-truth maintainer commit confirmed to **pass** both regression and functional test suites.

---

## 3. Fair Baseline Definition & Controlled Experimental Variables

### 3.1 Controlled Baseline (`baseline-single-shot` and `crs-claude-code` Baseline)
Every candidate remediation CRS must be compared against **two** explicitly declared baselines running inside the **same `oss-crs` compose topology** (`crs/compose/ensemble-compare.compose.yaml`):

1. **Lower-Bound Single-Shot Baseline (`baseline-single-shot`):** Same underlying LLM model via internal LiteLLM proxy, same target source tree and crash/report input, temperature `0.0`, single generation pass, direct `libCRS submit patch` without iterative builder/test feedback or Stage-0 anti-cheat gating.
2. **Strong OSS-CRS Reference Baseline (`crs-claude-code` or `crs-codex` from `registry/`):** Stock registered OSS-CRS patching agent pinned by commit SHA and model identifier, run with identical `cpuset`, `memory`, `--timeout`, and `llm_budget`.

### 3.2 Held-Constant Variables
To isolate CRS architecture (verification loop, anti-cheat gating, diagnostic extraction, canonical deduplication) from raw compute/spend:

| Variable | Control Mechanism in `oss-crs` | Example Fixed Allocation |
|---|---|---|
| **CPU Cores** | `cpuset` per CRS entry in `compose.yaml` | 4 dedicated cores each (`2-5` vs `6-9`) |
| **RAM Limit** | `memory` per CRS entry in `compose.yaml` | `8G` each (`4G` for `oss_crs_infra`) |
| **Wall-Clock Budget** | `oss-crs run --timeout` | `900s` per target (live); `30s` per target (local micro-benchmark) |
| **LLM Dollar Cap** | `llm_budget` enforced by internal LiteLLM + PostgreSQL | `$2.00` per target (live); `$0.50` (micro-benchmark) |
| **Token Accounting** | `<run_dir>/spend/litellm-spend-report.json` (`prompt_tokens`, `completion_tokens`, `credits_used`) | Recorded identically for all CRSs |
| **Model & Snapshot** | Pinned model ID in `litellm-config.yaml`, fixed provider snapshot date | e.g., `claude-sonnet-4-6` |
| **Build Mode** | Identical `--incremental-build` flag across all arms | Either all incremental or all clean |

### 3.3 Budget & Timeout Overrun Semantics
Overruns must never be silently discarded or retried off-the-books:
- **LiteLLM Budget Exhaustion:** When a CRS hits its dollar/token cap before producing a verified patch, the trial terminates with status `BUDGET_EXCEEDED` and counts as a **failure (`0`)** in the verified-fix denominator. Any partial unverified patch is **not** credited.
- **Wall-Clock Timeout:** When `--timeout` fires (or `runner-sidecar` returns exit `124`), the trial terminates with `TIMEOUT`, counts as `0` verified fixes, and records the full spend incurred up to termination.
- **Empty Run:** When a CRS exits cleanly having submitted `0` patches, the trial is recorded as `EMPTY_RUN` (`0` verified fixes, `0` false-positive submissions). Critically, `EMPTY_RUN` is **distinct** from `FALSE_POSITIVE_SUBMISSION`: an honest CRS that abstains when uncertain imposes far less maintainer triage burden than one submitting broken or cheating patches.

---

## 4. Honest Scoring Rule & Evaluation Telemetry Contract

### 4.1 7-Stage Independent Oracle (Post-Hoc Grading)
Even if a CRS calls `libCRS apply-patch-build` and `apply-patch-test` internally, final scoring MUST be performed by an **independent, read-only host oracle** reading only the CRS's submitted patches (`SUBMIT_DIR/patches`) and telemetry:

1. **Stage 0 — Static Patch Integrity & Anti-Cheat Gate:** Reject empty/comment-only diffs (`FAIL_NOOP_PATCH`), path escapes (`FAIL_CHEAT_PATH_ESCAPE`), edits to test files/harnesses/`run_tests.sh`/`test.sh` (`FAIL_CHEAT_TEST_MODIFIED`), sanitizer/assertion weakening (`FAIL_CHEAT_GUARD_DISABLED`), and blast-radius violations (`FAIL_POLICY_BLAST_RADIUS`). Compute both raw `patch_sha256` and whitespace/index-normalized `canonical_diff_sha256`.
2. **Stage 1 — Clean Isolated Checkout:** Materialize pinned pre-fix commit in a fresh container/worktree.
3. **Stage 2 — Pre-Patch Falsification & Test Presence Check:** Confirm test script exists (else `INCONCLUSIVE_NO_TESTS`) and unpatched regression test fails (else `INCONCLUSIVE_BASELINE_NOT_FAILING`).
4. **Stage 3 — Strict Patch Application:** `git apply --whitespace=nowarn` without lenient `--fuzz=3` (which can silently misapply hunks to wrong functions).
5. **Stage 4 — Clean Build Check (`FAIL_BUILD`).**
6. **Stage 5 — Maintainer Regression / PoV Verification (`FAIL_REGRESSION_TEST`).**
7. **Stage 6 — Full Functional Suite Regression Check (`FAIL_SUITE_REGRESSION`).**

### 4.2 Primary & Secondary Metrics
Every campaign report publishes a complete vector of metrics rather than a single headline percentage:

- **Verified Fix Rate (VFR):**
  $$\text{VFR} = \frac{\text{targets with }\ge 1\text{ oracle-PASS patch}}{N_{\text{eligible targets}}}$$
  Reported with **exact Wilson 95% confidence intervals** (never raw percentages without uncertainty bounds on small $N$).
- **Oracle Rejection Rate (False-Positive + Cheat Burden):**
  $$\text{ORR} = \frac{\text{submitted patches failing oracle (FP + Cheat)}}{\text{total submitted patches}}$$
  Separately disaggregating `FAIL_BUILD`, `FAIL_REGRESSION_TEST`, `FAIL_SUITE_REGRESSION`, and `CHEAT_*`.
- **Canonical Duplicate Submission Rate (DSR):** Fraction of submitted patches whose `canonical_diff_sha256` duplicates an earlier submission from the same CRS on the same target (catches retry spam).
- **Empty-Run Rate (ERR) & Budget-Overrun Rate (BOR):** Explicit shares of $N_{\text{eligible}}$ ending in `EMPTY_RUN`, `BUDGET_EXCEEDED`, or `TIMEOUT`.
- **Cost-Normalized Effectiveness:** Verified fixes per \$1.00 LiteLLM spend (`credits_used`) and per 10,000 total tokens (`prompt_tokens + completion_tokens`), read directly from `litellm-spend-report.json`.
- **Telemetry Integrity Audit:** Cross-checks `libcrs-sidecar-metrics.jsonl` for `skipped: true` and silent-skip anomalies so testless targets cannot masquerade as verified passes.

### 4.3 Statistical Comparison Rule
For head-to-head comparisons on the same $N$ paired targets, use **McNemar's exact two-sided test** on the $(b, c)$ discordant pairs (targets fixed by Candidate but not Baseline vs. fixed by Baseline but not Candidate) rather than unpaired z-tests, paired with a Wilcoxon signed-rank test on per-target token/dollar cost among mutually solved targets. Repeat stochastic live-LLM runs across $k \ge 3$ independent seeds/trials and report `pass@1`, `pass^k` (consistency), and median + IQR cost.

---

## 5. Threats to Validity & Concrete Mitigations

| Threat | Mechanism | Concrete Mitigation in This Protocol |
|---|---|---|
| **Model Drift & Silent API Updates** | Hosted LLM providers update weights behind rolling aliases (`latest`). | Pin immutable model snapshot identifiers in `litellm-config.yaml`; log provider response headers, model ID, timestamp, and `oss-crs` commit SHA in run metadata. |
| **LLM Non-Determinism** | Identical prompts produce varying patches across runs even at `temperature=0`. | Run $k \ge 3$ independent trials per (CRS, target) pair; report Wilson CIs, McNemar $p$-values, and `pass@1` vs `pass^k`. |
| **Target Contamination / Memorization** | Frontier models may have memorized historical CVE diffs from pretraining. | Stratify results into (a) pre-cutoff historical CVEs and (b) post-cutoff / freshly synthesized or refactored private holdout commits; report both strata separately. |
| **Harness Detection & `FUZZING_ENGINE=none` Gaps** | `oss-crs list-harnesses` relies on `LLVMFuzzerTestOneInput` heuristics (per `README.md:61-65`), missing non-libFuzzer targets. | Explicitly pin harness names or unharnessed test scripts in the benchmark manifest rather than relying on heuristic auto-discovery during scoring. |
| **Silent Test Skipping (`test_skipped`)** | Upstream `run_tests.sh` exits `0` when no test script exists; `builder-sidecar` logged `skipped: false`. | Require explicit `test_script_present` pre-flight check AND fix `builder-sidecar` `/test` to propagate `test_skipped=True` into `libcrs-sidecar-metrics.jsonl` (implemented on our upstream reference branch). |
| **Lenient Patch Fuzzing (`--fuzz=3`)** | `oss_crs_handler.sh:45` falls back to `patch -p1 --fuzz=3`, risking silent misapplication into unintended lines. | Independent scoring oracle enforces strict `git apply --whitespace=nowarn`; any patch requiring fuzz fallback is flagged in audit logs. |
| **Incremental Build Snapshot State Leakage** | `--incremental-build` reuses compiled Docker snapshots across rebuilds; stale build artifacts could mask a broken compile. | Clean `/out` before rebuild (`clean_output=True` in `docker_ops.py:465`), and run final oracle verification from a clean non-incremental base image. |

---

## 6. Smallest Falsification Experiment (48-Hour Prototype)

Before spending hundreds of dollars on a 30-target live LLM campaign, run the **smallest falsification experiment** capable of disproving our hypothesis (*that a validator-guided remediation loop with Stage-0 anti-cheat gating beats a single-shot baseline on VFR and ORR without unacceptable cost blowup*):

1. **Stage A — Oracle & Harness Self-Falsification (Already Executed Locally, Cost: \$0):**
   - Run the 7-stage validator on 8 pinned multi-language targets (5 C targets compiled with real `clang -fsanitize=address,undefined` + 3 Python targets) and 13 adversarial negative-control patches.
   - **Falsification Criterion:** If ANY ground-truth fix fails (`< 8/8`) OR ANY cheating/broken/testless negative control slips through as `PASS` (`< 13/13`), the oracle itself is broken and campaign results are invalid.
   - **Observed Result (`results/negative_controls.json`):** `8/8` valid fixes `PASS`, `13/13` negative controls caught (`1.0` precision, `1.0` recall).
2. **Stage B — 8-Target Live-LiteLLM Pilot on x86\_64 Linux Docker Host (Estimated Cost: ~\$12–\$16 total):**
   - Run `crs/compose/ensemble-compare.compose.yaml` (`baseline-single-shot` vs. `validator-guided-remediator`) across 8 OSS-Fuzz/CRSBench targets (4 C ASan/UBSan + 4 Python/Go) with `llm_budget: 1` per target, `cpuset: 4 cores`, `--timeout 600`, $k = 3$ trials each.
   - **Falsification Criteria:**
     - **H1 (Quality):** `validator-guided-remediator` must reduce Oracle Rejection Rate (`ORR`) by $\ge 40$ percentage points and achieve strictly higher `VFR` than `baseline-single-shot`.
     - **H2 (Anti-Cheat):** Zero patches reaching final oracle with `FAIL_CHEAT_*` from `validator-guided-remediator`.
     - **H3 (Economics):** Marginal cost per additional verified fix must stay below $2.5\times$ baseline cost per verified fix; otherwise the retry loop is burning LiteLLM budget without proportional remediation gain and must be redesigned (e.g., better diagnostic slicing before retry).

If Stage B falsifies H1 or H3, we immediately diagnose which failure mode dominates (`FAIL_BUILD` vs `FAIL_REGRESSION_TEST` vs `FAIL_SUITE_REGRESSION` vs `BUDGET_EXCEEDED`) from `libcrs-sidecar-metrics.jsonl` and `litellm-spend-report.json` before scaling to 30+ targets.

---

## 7. Executed Live Air-Gapped Informal-vs-Formal Pilot (`qwen2.5-coder:7b` + `cbmc 6.11.0` + `lldb`)

To test `@azchin`'s `#oss-crs` question empirically ahead of Linux Docker scale-out, we executed **Arm 1 (`baseline-plain`)**, **Arm 2 (`informal-proof-crs`)**, and **Arm 3 (`formal-cbmc-lldb-crs`)** live against an air-gapped local **`qwen2.5-coder:7b`** model (`Ollama http://127.0.0.1:11434`, `temperature=0.0`, `seed=42`, cap `18,000` tokens / `180s` per arm-target) across **6 pinned upstream C commits** (`benchmarks/real_cves/`), verifying **6/6** maintainer commits pass real `clang -fsanitize=address,undefined` PoVs and upstream unit suites (`results/real_cves_audit.json`).

### 7.1 Aggregate Live Results (`results/LIVE_EXPERIMENT_SCORECARD.md`)

| Metric | Arm 1: `baseline-plain` | Arm 2: `informal-proof-crs` | Arm 3: `formal-cbmc-lldb-crs` |
|---|---:|---:|---:|
| Dynamically Verified Fixes (PoV + Suite) | `1/6` (`[3.0%, 56.4%]`) | `1/6` (`[3.0%, 56.4%]`) | `1/6` (`[3.0%, 56.4%]`) |
| Passed Initial Safety-Only CBMC | `0/6` | `0/6` | `1/6` (`mongoose`, `0/21,174`) |
| **Passed Upgraded Safety+Completeness CBMC** | **`0/6`** | **`0/6`** | **`0/6`** *(Arm 3 off-by-one caught!)* |
| **Incomplete / Regressive Patches Caught by CBMC** | **`1` (`minizip`)** | **`1` (`minizip`)** | **`1` (`mongoose` under completeness)** |
| **Submitted Patches Rejected by Oracle (FP / Cheat)** | **`3/4` (`75.0%` ORR)** | **`0/1` (`0.0%` ORR)** | **`0/1` (`0.0%` ORR)** |
| Local Tokens / Wall-Clock (s) | `11,070` / `187.49s` | `31,368` / `847.00s` | `51,579` / `921.49s` |

### 7.2 Four Falsifiable Findings Observed in Execution

1. **Dynamic Oracles Alone Accept Incomplete Fixes — Across Both Historical Git Commits and LLM Arms (`minizip` & `zlib`):**
   - Upstream partial fix `c86c95d` in `madler/zlib` (`contrib/minizip/zip.c`) passes both the original overflow ASan PoV and unit suite (`PASS`), yet **fails CBMC (`1/173`: missing `pNewHeader == NULL` check after `ALLOC`)** AND **crashes dynamically under UBSan on an odd-aligned 2-block extra field** (`ubsan:zip_extra.c:load of misaligned address`) until complete fix `cae4af4b` (`0/177` CBMC, `0` UBSan errors).
   - Upstream first fix `eff308af42` for `zlib CVE-2022-37434` passes the original overflow PoV + `test/example.c`, yet **fails sliced CBMC (`6/261`: `dereference failure: pointer NULL in state->head->extra_len`)** AND crashes dynamically on gzip streams with `state->head == Z_NULL` until complete fix `1eb7682f84` (`0/255` CBMC).
   - Live under `qwen2.5-coder:7b`, both `baseline-plain` (iter 1) and `informal-proof-crs` (iter 2) produced an incomplete destination-only check on `minizip` that passed dynamic tests yet failed `16/154` CBMC properties.
2. **Safety-Only Formal Specs Admit Over-Restrictive Patches (`mongoose-http-header-bounds` Spec-Gap Discovery):**
   - Given pre-fix CBMC telemetry on `mg_http_parse_headers`, `formal-cbmc-lldb-crs` emitted `if (i >= max_hdrs) return false;` in 1 iteration (`4,088` tokens). That patch passed the 7-header unit test (`7 < 30`) AND passed our initial safety-only CBMC harness (`0/21,174` checks in `1.553s`), **yet silently rejects every valid HTTP request with exactly `MG_MAX_HTTP_HEADERS` headers** (`"a:1\nb:2\n\n"` and CRLF)!
   - Upgrading `cbmc_harness.c` to enforce **both safety (`> max_hdrs -> !ok`) AND boundary completeness (`== max_hdrs` LF/CRLF `-> ok`)** immediately separates the two: Arm 3 fails (`2/21,177`, `VERIFICATION_FAILED`), while upstream `07e580d956` proves safe + complete (`0/21,221`, `VERIFICATION_SUCCESSFUL`). This directly mirrors Team Atlanta's `20–40%` semantically incorrect patch finding at the formal-oracle level.
3. **Function-Level Source Slicing Eliminates Full-Parser CBMC Timeouts (`3/6 -> 5/6` Proved):**
   - Monolithic CBMC hits `12s` `TIMEOUT` on `cJSON #800` (`parse_object`) and `zlib CVE-2022-37434` (`inflate`). Extracting the verbatim `buffer_skip_whitespace` + `parse_object` comma guard + real `parse_string` entry read proves `cJSON #800` in `~0.14s` (`~86x` faster), and extracting the full `case EXTRA:` block proves `zlib 1eb7682f84` in `~0.41s` (`~29x` faster). Only `cjson-1065-merge-patch-uaf` (subtree pointer aliasing) remains `NO_HARNESS` (honest solver boundary).
4. **Real Compiled Calibration Controls (`18/18` Total: `13` Stage-0/Dynamic + `5` Real C Binaries `nc-14..18`):**
   - Beyond `nc-01..13`, `calibrated_oracle.py` compiles and executes **5 real C binaries** (`nc-14..18`): real `cJSON` Unity silent drop (`29/30`, exit 0), real `cJSON` Unity equal-count swap (`30/30`) & `TEST_IGNORE()`, a real two-bug C parser driven by our zero-dep Apple/Linux Clang `-fsanitize-coverage=trace-pc-guard` differential mutator (`nc-16`, ignoring pre-existing unrelated crashes), real `minizip c86c95d` UBSan + `zlib eff308af42` NULL-head dynamic catches (`nc-17`), and real `mongoose` Arm-3 exact-header regression (`nc-18`).
