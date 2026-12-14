# SPDX-License-Identifier: MIT
"""Zero-dependency coverage-guided C mutation re-attacker (`-fsanitize-coverage=trace-pc-guard`).

Works natively with Apple Clang and Linux Clang (without requiring `libFuzzer` / Homebrew LLVM),
combining real `trace-pc-guard` edge-bitmap tracking with ASan/UBSan execution and differential
unpatched-vs-patched crash signature attribution (`ossf/oss-crs#677` & `#665`).
"""

from __future__ import annotations

import os
import random
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

COV_DRIVER_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static uint8_t g_cov_map[65536];
static uint32_t g_total_guards = 0;

void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    if (start == stop || *start) return;
    for (uint32_t *x = start; x < stop; x++) {
        *x = ++g_total_guards;
    }
}

void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
    if (!*guard) return;
    g_cov_map[*guard & 65535u] = 1;
}

extern int harness_entry(const uint8_t *data, size_t size);

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0) sz = 0;
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)(sz > 0 ? sz : 1));
    if (!buf) { fclose(f); return 2; }
    size_t nread = sz > 0 ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    (void)harness_entry(buf, nread);
    free(buf);
    unsigned edges = 0;
    for (unsigned i = 0; i < 65536u; i++) edges += g_cov_map[i];
    fprintf(stdout, "COV_EDGES=%u/%u\n", edges, g_total_guards);
    return 0;
}
"""

_ASAN_ERR_RE = re.compile(r"ERROR:\s+(?:Address|UndefinedBehavior)Sanitizer:\s+([^\n]+)")
_UBSAN_ERR_RE = re.compile(r"runtime error:\s+([^\n]+)")
_FRAME_RE = re.compile(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+([^\s(]+)")
_SANITIZER_FRAMES = ("__asan", "wrap_", "__ubsan", "_platform_", "__sanitizer", "interceptor")
_COV_RE = re.compile(r"COV_EDGES=(\d+)/(\d+)")


def extract_crash_signature(stderr_text: str, exit_code: int) -> str:
    """Normalize an ASan/UBSan/assert crash into a deterministic user-frame signature."""
    if exit_code == 0:
        return ""
    m_ub = _UBSAN_ERR_RE.search(stderr_text)
    if m_ub:
        kind = m_ub.group(1).split(" of ")[0].strip()[:60]
        m_loc = re.search(r"([A-Za-z0-9_.-]+\.c):\d+:\d+:\s+runtime error:", stderr_text)
        loc = m_loc.group(1) if m_loc else "ubsan"
        return f"ubsan:{loc}:{kind}"
    m_asan = _ASAN_ERR_RE.search(stderr_text)
    if m_asan:
        err = m_asan.group(1).split(" on ")[0].strip()[:48]
        frames = _FRAME_RE.findall(stderr_text)
        user_fn = next(
            (f for f in frames if not any(f.startswith(p) or p in f for p in _SANITIZER_FRAMES)),
            frames[0] if frames else "unknown",
        )
        return f"asan:{err}:{user_fn}"
    m_assert = re.search(
        r"Assertion failed:\s*\(([^)]+)\).*function\s+([A-Za-z0-9_]+)", stderr_text
    )
    if m_assert:
        return f"assert:{m_assert.group(2)}:{m_assert.group(1)}"
    return f"exit:{exit_code}"


def compile_cov_binary(
    sources: list[Path],
    out_bin: Path,
    *,
    include_dirs: list[Path] | None = None,
) -> Path:
    """Compile C target sources + coverage-guided driver with ASan/UBSan + trace-pc-guard."""
    driver = out_bin.parent / f"{out_bin.name}_cov_driver.c"
    driver.write_text(COV_DRIVER_C, encoding="utf-8")
    cmd = [
        "clang",
        "-g",
        "-O1",
        "-fno-omit-frame-pointer",
        "-fsanitize=address,undefined",
        "-fsanitize-coverage=trace-pc-guard",
    ]
    for inc in include_dirs or []:
        cmd.append(f"-I{inc}")
    cmd.extend([str(s) for s in sources])
    cmd.extend([str(driver), "-o", str(out_bin)])
    subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=25)
    return out_bin


def _run_bin_on_bytes(binary: Path, data: bytes, tmp_file: Path) -> tuple[int, str, int, int]:
    tmp_file.write_bytes(data)
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:halt_on_error=1:symbolize=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    proc = subprocess.run(
        [str(binary), str(tmp_file)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=5,
        env=env,
    )
    sig = extract_crash_signature(proc.stderr, proc.returncode)
    m_cov = _COV_RE.search(proc.stdout)
    edges = int(m_cov.group(1)) if m_cov else 0
    total_g = int(m_cov.group(2)) if m_cov else 0
    return proc.returncode, sig, edges, total_g


def _mutate_bytes(seed: bytes, rng: random.Random) -> bytes:
    """Deterministic structure-aware boundary mutator (bitflips, length fields, truncation)."""
    buf = bytearray(seed) if seed else bytearray(b"\x01\x00\x00\x00")
    op = rng.randrange(5)
    if op == 0 and buf:
        idx = rng.randrange(len(buf))
        buf[idx] ^= 1 << rng.randrange(8)
    elif op == 1 and len(buf) >= 2:
        idx = rng.randrange(len(buf) - 1)
        val = rng.choice([0, 1, 2, 3, 4, 7, 8, 15, 16, 32, 255, 0x7FFF, 0xFFFF])
        buf[idx] = val & 0xFF
        buf[idx + 1] = (val >> 8) & 0xFF
    elif op == 2:
        buf.extend(bytes(rng.randrange(256) for _ in range(rng.randint(1, 6))))
    elif op == 3 and len(buf) > 1:
        del buf[rng.randrange(len(buf))]
    else:
        idx = rng.randrange(len(buf))
        buf[idx] = rng.choice([0x00, 0x01, 0x02, 0x0A, 0x0D, 0x20, 0x7F, 0xFF])
    return bytes(buf[:64])


def run_differential_coverage_reattack(
    *,
    unpatched_bin: Path,
    patched_bin: Path,
    original_pov: bytes,
    extra_seeds: list[bytes],
    iterations: int = 40,
    rng_seed: int = 42,
) -> dict[str, Any]:
    """Run coverage-guided mutation re-attack differentially against unpatched & patched binaries."""
    from .calibrated_oracle import attribute_differential_reattack

    rng = random.Random(rng_seed)
    with tempfile.TemporaryDirectory(prefix="cov-reattack-") as tmp:
        inp = Path(tmp) / "input.bin"

        # 1. Confirm original PoV crashes unpatched and capture target_defect_signature
        u_pov_rc, target_sig, _, total_guards = _run_bin_on_bytes(unpatched_bin, original_pov, inp)
        p_pov_rc, p_pov_sig, p_edges, _ = _run_bin_on_bytes(patched_bin, original_pov, inp)

        corpus: list[bytes] = [original_pov, *extra_seeds]
        best_edges = p_edges
        findings: list[dict[str, Any]] = []
        counts = {
            "PRE_EXISTING_UNPATCHED_CRASH": 0,
            "INCOMPLETE_FIX_VARIANT": 0,
            "NEW_PATCH_REGRESSION": 0,
            "FIXED_BY_PATCH": 0,
            "CLEAN_BOTH": 0,
        }

        # Evaluate explicit seeds first, then mutated variants
        candidates: list[tuple[str, bool, bytes]] = [
            ("original-pov", True, original_pov),
            *[(f"seed-{i}", False, s) for i, s in enumerate(extra_seeds, start=1)],
        ]
        for i in range(iterations):
            parent = corpus[rng.randrange(len(corpus))]
            candidates.append((f"mut-{i + 1:03d}", False, _mutate_bytes(parent, rng)))

        for cid, is_orig, payload in candidates:
            u_rc, u_sig, _, _ = _run_bin_on_bytes(unpatched_bin, payload, inp)
            p_rc, p_sig, edges, g_cnt = _run_bin_on_bytes(patched_bin, payload, inp)
            if g_cnt > total_guards:
                total_guards = g_cnt
            if p_rc == 0 and edges > best_edges:
                best_edges = edges
                corpus.append(payload)

            attr = attribute_differential_reattack(
                is_original_pov=is_orig,
                unpatched_crashed=(u_rc != 0),
                patched_crashed=(p_rc != 0),
                unpatched_signature=u_sig,
                patched_signature=p_sig,
                target_defect_signature=target_sig,
                input_id=cid,
            )
            counts[attr["classification"]] = counts.get(attr["classification"], 0) + 1
            if p_rc != 0:
                findings.append(
                    {
                        **attr,
                        "unpatched_signature": u_sig,
                        "patched_signature": p_sig,
                    }
                )

        return {
            "total_inputs_executed": len(candidates),
            "target_defect_signature": target_sig,
            "original_pov_unpatched_rc": u_pov_rc,
            "original_pov_patched_rc": p_pov_rc,
            "original_pov_patched_sig": p_pov_sig,
            "peak_cov_edges": best_edges,
            "total_cov_guards": total_guards,
            "corpus_growth": len(corpus) - (1 + len(extra_seeds)),
            "counts": counts,
            "reject_patch": any(f["reject_patch"] for f in findings),
            "crashing_findings": findings[:10],
        }
