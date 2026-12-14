# Known-Good First Run Tutorial (`cesanta/mongoose` · Zero Docker Required)

> Modeled on the [`privateerproj.com/tutorials/first-run/`](https://privateerproj.com/tutorials/first-run/) pattern recommended by Laura Guazzelli (`@lgezz`) during the **December 14, 2026 OpenSSF CRS SIG meeting** — complementing [`docs/videos/01-setup.mp4`](https://youtu.be/4CxhQHWZsCk) (`uv run oss-crs setup`, whose Phase 2 cgroup v2 setup applies to Linux x86\_64 only) so new contributors can confirm preflight checks, anti-cheat gating, dynamic sanitizers, and formal verification work on a **known-good defect** before running full Docker campaigns.

**Estimated time:** `3 minutes` · **Target:** `mongoose-http-header-bounds` (`cesanta/mongoose` `53d2356472` -> `07e580d956`, CWE-20) · **Prerequisites:** `uv`, `clang` (with ASan/UBSan), `cbmc` (tested with `6.11.0`), `lldb`.

---

## Step 1 — Run the Campaign-Health Pre-Flight Gate (Catch Silent Failures First)

In the Nov 16 & Dec 14 CRS SIG calls, healthy containers (`exit 0`) silently ran for hours with `0` seeds, missing `compile_commands.json`, or misconfigured `cpuset` / `0G` memory limits. Always run `preflight` first:

```bash
uv run oss-crs-eval preflight \
  --compose crs/compose/airgapped-3arm.compose.yaml \
  --host-cpus 8
```

**Expected result:** `overall: "PASS"` (all memory limits `> 0`, non-overlapping `cpuset` ranges within `0-7`, and every `REMEDIATOR_MODEL` present in the referenced LiteLLM config).  
*(Try passing `--host-cpus 2` to simulate a 2-vCPU GitHub Codespace — `preflight` immediately fails fast with the exact out-of-range CPU message before launching containers!)*

---

## Step 2 — Verify the Known-Good Baseline Fails and the Maintainer Fix Passes

```bash
uv run oss-crs-eval audit-real-cves --out-file /tmp/first-run-audit.json
```

Confirm these exact values for **`mongoose-http-header-bounds`** inside `/tmp/first-run-audit.json`:
- `base_pov_exit_code`: **`-6`** (`SIGABRT` from `assert(r == -1)` in `pov_hdrs.c` — excess headers were silently truncated instead of rejected; the other 5 C targets trigger direct ASan/UBSan memory-safety crashes)
- `fix_dynamic_verdict`: **`"PASS"`** (PoV rejected properly + upstream test suite passes)
- `fix_cbmc_status`: **`"VERIFICATION_SUCCESSFUL"`** (`~1.5s`, `0 / 21,221` checks across BOTH excess-header rejection AND exact-`MG_MAX_HTTP_HEADERS` LF/CRLF completeness!)

If all three match, your local compiler, sanitizer, `lldb`, and `cbmc` toolchain are healthy.

---

## Step 3 — Verify Sliced CBMC, Spec-Completeness & Real Compiled C Controls (`nc-14..18`)

```bash
uv run oss-crs-eval audit-calibrated --out-dir /tmp/first-run-cal
```

This runs source-extracted CBMC 6.11.0 slicing (`zlib CVE-2022-37434` and `cJSON #800`), the `mongoose` safety-vs-completeness audit, and `5/5` **real compiled C binary** calibration controls (`nc-14..18`):
1. `zlib` vulnerable `b8bd09801f` -> `VERIFICATION_FAILED` (`5/255`, unsigned underflow + heap OOB)
2. `zlib` upstream **first fix** `eff308af42` -> **`VERIFICATION_FAILED`** (`6/261`, `dereference failure: pointer NULL in state->head->extra_len` — even though `eff308af42` passes the original overflow PoV + `test/example.c`!)
3. `zlib` upstream **complete fix** `1eb7682f84` -> **`VERIFICATION_SUCCESSFUL`** (`0/255` in `~0.41s`)
4. `mongoose` Arm-3 over-restrictive patch (`if (i >= max_hdrs) return false;`) -> **`VERIFICATION_FAILED`** (`2/21,177`, rejects valid exact-`max_hdrs` LF/CRLF requests) vs upstream `07e580d956` -> **`VERIFICATION_SUCCESSFUL`** (`0/21,221`)
5. Deterministic `#648` `selection` record picks `patch-zlib-1eb7682f84` linked to the exact bridged `#310` zlib `DefectRecord`.

---

## Step 4 — Optional: Add an LLM (Air-Gapped Ollama or Meta Model API `meta/muse-*`)

- **Air-gapped Defense Track (zero internet, zero keys):** Start `ollama serve && ollama pull qwen2.5-coder:7b` and run `uv run oss-crs-eval live-experiment --targets mongoose-http-header-bounds`.
- **Meta Model API Scaling (`https://api.meta.ai/v1`, LiteLLM `v1.109.1`):** Export `META_API_KEY` and use `crs/compose/meta-ai-muse-3arm.compose.yaml` (`meta/muse-spark-1.3` / `meta/muse-wonder-1.0`, identical `llm_budget: 20` per arm — note Meta retired the legacy `api.llama.com` / `meta_llama/` API on July 6, 2026).
