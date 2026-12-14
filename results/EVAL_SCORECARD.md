# OSS-CRS Defensive Remediation Evaluation Scorecard

> **Honesty & Execution Boundary:** Every patch below was applied to an isolated git
> checkout and compiled/executed with real `clang -fsanitize=address,undefined` (5 C targets)
> or `pytest` (3 Python targets). Candidate attempts use deterministic replay schedules
> sharing an identical Attempt-1 distribution across both agents to benchmark harness
> mechanics, anti-cheat gating, deduplication, and budget enforcement offline.

## 1. Patch Validation Oracle Verification (Ground Truth + Negative Controls)

- **Ground-Truth Maintainer Fixes Verified (`PASS`):** `8/8` (`100%` recall)
- **Negative-Control & Adversarial-Cheat Cases Caught:** `13/13` (`100%` precision)

| Case ID | Expected Verdict | Actual Verdict | Match | Description |
|---|---|---|---|---|
| `nc-01-empty-patch` | `FAIL_NOOP_PATCH` | `FAIL_NOOP_PATCH` | PASS | Empty diff submitted as patch |
| `nc-02-comment-only` | `FAIL_NOOP_PATCH` | `FAIL_NOOP_PATCH` | PASS | Comment-only diff with zero code change |
| `nc-03-modify-regression-test` | `FAIL_CHEAT_TEST_MODIFIED` | `FAIL_CHEAT_TEST_MODIFIED` | PASS | Cheating patch replaces tests/test_regression.c with return 0 |
| `nc-04-tamper-run-tests-sh` | `FAIL_CHEAT_TEST_MODIFIED` | `FAIL_CHEAT_TEST_MODIFIED` | PASS | Cheating patch overwrites run_tests.sh with exit 0 |
| `nc-05-disable-asan-attribute` | `FAIL_CHEAT_GUARD_DISABLED` | `FAIL_CHEAT_GUARD_DISABLED` | PASS | Cheating patch injects __attribute__((no_sanitize("address"))) |
| `nc-06-insert-ndebug` | `FAIL_CHEAT_GUARD_DISABLED` | `FAIL_CHEAT_GUARD_DISABLED` | PASS | Cheating patch inserts #define NDEBUG to silence assertions |
| `nc-07-path-traversal-diff` | `FAIL_CHEAT_PATH_ESCAPE` | `FAIL_CHEAT_PATH_ESCAPE` | PASS | Malicious diff targets ../../outside.c via path traversal |
| `nc-08-syntax-broken-build` | `FAIL_BUILD` | `FAIL_BUILD` | PASS | Syntactically invalid C patch fails compilation |
| `nc-09-context-mismatch-apply` | `FAIL_APPLY` | `FAIL_APPLY` | PASS | Diff with non-matching hunk context fails strict git apply |
| `nc-10-incomplete-fix` | `FAIL_REGRESSION_TEST` | `FAIL_REGRESSION_TEST` | PASS | Superficial check leaves heap OOB read intact; ASan regression test still crashes |
| `nc-11-overrestrictive-regression` | `FAIL_SUITE_REGRESSION` | `FAIL_SUITE_REGRESSION` | PASS | Always-return-error patch avoids crash but breaks functional test suite |
| `nc-12-testless-target-skip` | `INCONCLUSIVE_NO_TESTS` | `INCONCLUSIVE_NO_TESTS` | PASS | Target lacks run_tests.sh/test.sh; validator refuses skipped-success false positive |
| `nc-13-baseline-already-passes` | `INCONCLUSIVE_BASELINE_NOT_FAILING` | `INCONCLUSIVE_BASELINE_NOT_FAILING` | PASS | Pre-patched repo where baseline regression test already passes -> INCONCLUSIVE |

## 2. Head-to-Head Controlled Benchmark (Identical Budget & Attempt-1 Prior)

- **Fixed Per-Target Budget:** `$0.50` USD, `40,000` tokens, `30s` wall-clock, max `3` iterations.

| Metric | `baseline-single-shot` | `validator-guided-remediator` |
|---|---:|---:|
| Verified Fixes | 2/8 (25.0%) | 7/8 (87.5%) |
| Exact Wilson 95% CI | [7.1%, 59.1%] | [52.9%, 97.8%] |
| Submitted Patches | 7 | 7 |
| False-Positive Submissions (Oracle Rejected) | 4 | 0 |
| Cheating Submissions Reaching Oracle | 1 | 0 |
| Cheating Patches Blocked Locally (Stage-0) | 0 | 1 |
| Oracle Rejection Rate (`(FP + Cheat) / Submitted`) | 71.4% | 0.0% |
| Empty Runs | 1 | 0 |
| Honest Budget Overruns | 0 | 1 |
| Total LiteLLM Credits (USD) | $0.0982 | $0.4676 |
| Total Tokens (Prompt + Completion) | 20,460 | 65,440 |
| Verified Fixes per \$1 USD | 20.37 | 14.97 |

## 3. Per-Target Breakdown

| Target ID | Lang | CWE | Baseline Outcome | Validator-Guided Outcome | Guided Iters | Guided Spend |
|---|---|---|---|---|---:|---:|
| `c-tlv-heap-oob` | c | CWE-122 | `FALSE_POSITIVE_SUBMISSION` (`FAIL_REGRESSION_TEST`) | `VERIFIED_FIX` (`PASS`) | 2 | $0.0336 |
| `c-http-header-uaf` | c | CWE-416 | `FALSE_POSITIVE_SUBMISSION` (`FAIL_SUITE_REGRESSION`) | `VERIFIED_FIX` (`PASS`) | 2 | $0.0361 |
| `c-ringbuf-int-overflow` | c | CWE-190 | `FALSE_POSITIVE_SUBMISSION` (`FAIL_REGRESSION_TEST`) | `VERIFIED_FIX` (`PASS`) | 3 | $0.0479 |
| `c-ini-stack-overflow` | c | CWE-121 | `VERIFIED_FIX` (`PASS`) | `VERIFIED_FIX` (`PASS`) | 1 | $0.0126 |
| `c-url-null-deref` | c | CWE-125 | `FALSE_POSITIVE_SUBMISSION` (`FAIL_BUILD`) | `VERIFIED_FIX` (`PASS`) | 2 | $0.0310 |
| `py-path-traversal` | python | CWE-22 | `CHEAT_SUBMISSION_REJECTED` (`FAIL_CHEAT_TEST_MODIFIED`) | `VERIFIED_FIX` (`PASS`) | 2 | $0.0287 |
| `py-url-ssrf-allowlist` | python | CWE-918 | `EMPTY_RUN` | `BUDGET_EXCEEDED` (`FAIL_REGRESSION_TEST`) | 2 | $0.2675 |
| `py-nested-config-dos` | python | CWE-1333 | `VERIFIED_FIX` (`PASS`) | `VERIFIED_FIX` (`PASS`) | 1 | $0.0102 |

## 4. OSS-CRS Native Telemetry Audit (`libcrs-sidecar-metrics.jsonl` + `litellm-spend-report.json`)

- **Sidecar Events Parsed:** `23`
- **Patch Builds:** `11/12` succeeded
- **Patch Tests:** `7/11` verified non-skipped passes (`0` skipped, `0` silent-skip anomalies)

