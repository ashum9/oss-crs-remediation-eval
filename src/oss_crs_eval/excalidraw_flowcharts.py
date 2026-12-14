# SPDX-License-Identifier: MIT
"""Authentic Excalidraw scene (.excalidraw) & hand-drawn SVG flowchart generator.

Produces deterministic Excalidraw v2 JSON scenes alongside sketchy double-pass
rough-stroke SVG flowcharts (with curved arrows, open-V arrowheads, Excalifont
handwriting typography, and Excalidraw pastel fills) for both the static
web explorer and the LFX proposal PDF.
"""

from __future__ import annotations

import hashlib
import json
import math
from html import escape
from pathlib import Path
from typing import Any

EXCALIFONT = "'Excalifont', 'Comic Sans MS', 'Bradley Hand', 'Chalkboard SE', cursive"
MONO_FONT = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace"

# Excalidraw open-color palette pairings: (fill, stroke, title_ink, body_ink)
PALETTE: dict[str, tuple[str, str, str, str]] = {
    "blue": ("#e7f5ff", "#1971c2", "#1864ab", "#1e293b"),
    "green": ("#ebfbee", "#2f9e44", "#2b8a3e", "#1e293b"),
    "amber": ("#fff9db", "#e67700", "#d9480f", "#26251e"),
    "red": ("#ffe3e3", "#e03131", "#c92a2a", "#1e293b"),
    "violet": ("#f3f0ff", "#6741d9", "#5f3dc4", "#1e293b"),
    "teal": ("#e6fcf5", "#0c8599", "#0b7285", "#1e293b"),
    "slate": ("#f8f9fa", "#495057", "#212529", "#495057"),
}


def _jitter(seed_str: str, salt: int, mag: float = 1.4) -> float:
    h = hashlib.sha256(f"{seed_str}:{salt}".encode()).digest()
    val = int.from_bytes(h[:4], "big") / 0xFFFFFFFF
    return (val * 2.0 - 1.0) * mag


def _rough_line_path(
    x1: float, y1: float, x2: float, y2: float, seed: str, pass_idx: int = 0
) -> str:
    mx = (x1 + x2) / 2.0 + _jitter(seed, pass_idx * 10 + 1, 1.3)
    my = (y1 + y2) / 2.0 + _jitter(seed, pass_idx * 10 + 2, 1.3)
    sx = x1 + _jitter(seed, pass_idx * 10 + 3, 0.7)
    sy = y1 + _jitter(seed, pass_idx * 10 + 4, 0.7)
    ex = x2 + _jitter(seed, pass_idx * 10 + 5, 0.7)
    ey = y2 + _jitter(seed, pass_idx * 10 + 6, 0.7)
    return f"M {sx:.1f} {sy:.1f} Q {mx:.1f} {my:.1f} {ex:.1f} {ey:.1f}"


def _rough_rect_paths(
    x: float, y: float, w: float, h: float, seed: str, r: float = 10.0
) -> tuple[str, str, str]:
    """Return (smooth_fill_path, primary_sketch_stroke, secondary_sketch_stroke)."""
    r = min(r, w * 0.18, h * 0.25)
    fill_d = (
        f"M {x + r:.1f} {y:.1f} L {x + w - r:.1f} {y:.1f} "
        f"Q {x + w:.1f} {y:.1f} {x + w:.1f} {y + r:.1f} "
        f"L {x + w:.1f} {y + h - r:.1f} "
        f"Q {x + w:.1f} {y + h:.1f} {x + w - r:.1f} {y + h:.1f} "
        f"L {x + r:.1f} {y + h:.1f} "
        f"Q {x:.1f} {y + h:.1f} {x:.1f} {y + h - r:.1f} "
        f"L {x:.1f} {y + r:.1f} "
        f"Q {x:.1f} {y:.1f} {x + r:.1f} {y:.1f} Z"
    )
    edges = [
        (x + r * 0.5, y, x + w - r * 0.5, y),
        (x + w, y + r * 0.5, x + w, y + h - r * 0.5),
        (x + w - r * 0.5, y + h, x + r * 0.5, y + h),
        (x, y + h - r * 0.5, x, y + r * 0.5),
    ]
    p1_parts = [
        _rough_line_path(ax, ay, bx, by, f"{seed}:e{idx}", 0)
        for idx, (ax, ay, bx, by) in enumerate(edges)
    ]
    p2_parts = [
        _rough_line_path(ax, ay, bx, by, f"{seed}:e{idx}", 1)
        for idx, (ax, ay, bx, by) in enumerate(edges)
    ]
    return fill_d, " ".join(p1_parts), " ".join(p2_parts)


def _rough_diamond_paths(
    cx: float, cy: float, w: float, h: float, seed: str
) -> tuple[str, str, str]:
    pts = [
        (cx, cy - h / 2.0),
        (cx + w / 2.0, cy),
        (cx, cy + h / 2.0),
        (cx - w / 2.0, cy),
    ]
    fill_d = " ".join(
        [f"{'M' if i == 0 else 'L'} {px:.1f} {py:.1f}" for i, (px, py) in enumerate(pts)] + ["Z"]
    )
    edges = [(pts[i], pts[(i + 1) % 4]) for i in range(4)]
    p1 = " ".join(
        _rough_line_path(a[0], a[1], b[0], b[1], f"{seed}:d{i}", 0)
        for i, (a, b) in enumerate(edges)
    )
    p2 = " ".join(
        _rough_line_path(a[0], a[1], b[0], b[1], f"{seed}:d{i}", 1)
        for i, (a, b) in enumerate(edges)
    )
    return fill_d, p1, p2


def _rough_arrow(
    pts: list[tuple[float, float]],
    seed: str,
    color: str = "#343a40",
    dashed: bool = False,
    label: str | None = None,
    label_pos: tuple[float, float] | None = None,
    pill_bg: str = "#ffffff",
) -> tuple[list[str], list[dict[str, Any]]]:
    """Build sketchy bezier/polyline arrow SVG lines + corresponding Excalidraw arrow element."""
    svg_lines: list[str] = []
    dash_attr = ' stroke-dasharray="7 5"' if dashed else ""

    if len(pts) == 2:
        (x1, y1), (x2, y2) = pts
        dx, dy = x2 - x1, y2 - y1
        dist = max(1.0, math.hypot(dx, dy))
        nx, ny = -dy / dist, dx / dist
        curve_mag = min(8.0, dist * 0.04) * _jitter(seed, 77, 1.0)
        mx = (x1 + x2) / 2.0 + nx * curve_mag
        my = (y1 + y2) / 2.0 + ny * curve_mag
        path1 = f"M {x1:.1f} {y1:.1f} Q {mx:.1f} {my:.1f} {x2:.1f} {y2:.1f}"
        path2 = f"M {x1 + 0.6:.1f} {y1 + 0.4:.1f} Q {mx - 0.5:.1f} {my + 0.7:.1f} {x2:.1f} {y2:.1f}"
        ang = math.atan2(y2 - my, x2 - mx)
    else:
        segs1 = []
        segs2 = []
        for i in range(len(pts) - 1):
            a, b = pts[i], pts[i + 1]
            segs1.append(_rough_line_path(a[0], a[1], b[0], b[1], f"{seed}:s{i}", 0))
            segs2.append(_rough_line_path(a[0], a[1], b[0], b[1], f"{seed}:s{i}", 1))
        path1 = " ".join(segs1)
        path2 = " ".join(segs2)
        a, b = pts[-2], pts[-1]
        ang = math.atan2(b[1] - a[1], b[0] - a[0])

    ex, ey = pts[-1]
    head_len = 10.5
    spread = 0.45
    hx1 = ex - head_len * math.cos(ang - spread)
    hy1 = ey - head_len * math.sin(ang - spread)
    hx2 = ex - head_len * math.cos(ang + spread)
    hy2 = ey - head_len * math.sin(ang + spread)
    head_d = f"M {hx1:.1f} {hy1:.1f} L {ex:.1f} {ey:.1f} L {hx2:.1f} {hy2:.1f}"

    svg_lines.append(
        f'  <path d="{path1}" fill="none" stroke="{color}" stroke-width="1.9" '
        f'stroke-linecap="round" stroke-linejoin="round"{dash_attr}/>'
    )
    svg_lines.append(
        f'  <path d="{path2}" fill="none" stroke="{color}" stroke-width="1.15" '
        f'stroke-linecap="round" opacity="0.6"{dash_attr}/>'
    )
    svg_lines.append(
        f'  <path d="{head_d}" fill="none" stroke="{color}" stroke-width="2.1" '
        f'stroke-linecap="round" stroke-linejoin="round"/>'
    )

    if label:
        lx, ly = (
            label_pos
            if label_pos
            else (
                sum(p[0] for p in pts) / len(pts),
                sum(p[1] for p in pts) / len(pts),
            )
        )
        bw = max(54.0, len(label) * 6.9 + 16.0)
        svg_lines.append(
            f'  <rect x="{lx - bw / 2:.1f}" y="{ly - 11:.1f}" width="{bw:.1f}" height="21" '
            f'rx="6" fill="{pill_bg}" stroke="{color}" stroke-width="1.0" opacity="0.96"/>'
        )
        svg_lines.append(
            f'  <text x="{lx:.1f}" y="{ly + 3.5:.1f}" text-anchor="middle" '
            f'font-family="{EXCALIFONT}" font-size="11.5" font-weight="600" fill="{color}">'
            f"{escape(label)}</text>"
        )

    x0, y0 = pts[0]
    rel_pts = [[round(px - x0, 1), round(py - y0, 1)] for px, py in pts]
    xs = [p[0] for p in rel_pts]
    ys = [p[1] for p in rel_pts]
    exc_elems: list[dict[str, Any]] = [
        {
            "id": f"arr-{seed}",
            "type": "arrow",
            "x": x0,
            "y": y0,
            "width": max(1.0, max(xs) - min(xs)),
            "height": max(1.0, max(ys) - min(ys)),
            "angle": 0,
            "strokeColor": color,
            "backgroundColor": "transparent",
            "fillStyle": "solid",
            "strokeWidth": 2,
            "strokeStyle": "dashed" if dashed else "solid",
            "roughness": 1,
            "opacity": 100,
            "points": rel_pts,
            "startArrowhead": None,
            "endArrowhead": "arrow",
            "seed": abs(hash(seed)) % 1000000,
        }
    ]
    return svg_lines, exc_elems


def _rough_box(
    *,
    x: float,
    y: float,
    w: float,
    h: float,
    tone: str,
    title: str,
    lines: list[str],
    seed: str,
    badge: str | None = None,
    dashed: bool = False,
) -> tuple[list[str], list[dict[str, Any]]]:
    fill_col, stroke_col, title_col, body_col = PALETTE[tone]
    fill_d, p1, p2 = _rough_rect_paths(x, y, w, h, seed)
    dash_attr = ' stroke-dasharray="6 4"' if dashed else ""

    svg: list[str] = [
        f'  <path d="{fill_d}" fill="{fill_col}" opacity="0.96"/>',
        # Soft Excalidraw hachure accent strip on top-left corner for tactile sketch look
        f'  <path d="M {x + 8:.1f} {y + 16:.1f} L {x + 16:.1f} {y + 8:.1f} '
        f'M {x + 8:.1f} {y + 24:.1f} L {x + 24:.1f} {y + 8:.1f}" '
        f'stroke="{stroke_col}" stroke-width="1.0" opacity="0.22" stroke-linecap="round"/>',
        f'  <path d="{p1}" fill="none" stroke="{stroke_col}" stroke-width="1.95" stroke-linecap="round"{dash_attr}/>',
        f'  <path d="{p2}" fill="none" stroke="{stroke_col}" stroke-width="1.1" stroke-linecap="round" opacity="0.58"{dash_attr}/>',
    ]

    cx = x + w / 2.0
    if badge:
        bw = max(56.0, len(badge) * 6.4 + 14.0)
        bx = x + w - bw - 10.0
        by = y - 10.0
        svg.append(
            f'  <rect x="{bx:.1f}" y="{by:.1f}" width="{bw:.1f}" height="19" rx="9" '
            f'fill="{stroke_col}"/>'
        )
        svg.append(
            f'  <text x="{bx + bw / 2.0:.1f}" y="{by + 13:.1f}" text-anchor="middle" '
            f'font-family="{MONO_FONT}" font-size="9.6" font-weight="700" fill="#ffffff">'
            f"{escape(badge)}</text>"
        )

    title_fs = 12.2 if len(title) > 54 else (13.2 if len(title) > 40 else 14.0)
    top_y = y + 24.0
    svg.append(
        f'  <text x="{cx:.1f}" y="{top_y:.1f}" text-anchor="middle" '
        f'font-family="{EXCALIFONT}" font-size="{title_fs:.1f}" font-weight="700" fill="{title_col}">'
        f"{escape(title)}</text>"
    )
    for idx, line in enumerate(lines):
        ly = top_y + 18.0 + idx * 15.5
        body_fs = 10.2 if len(line) > 58 else (10.9 if len(line) > 32 else 11.5)
        svg.append(
            f'  <text x="{cx:.1f}" y="{ly:.1f}" text-anchor="middle" '
            f'font-family="{EXCALIFONT}" font-size="{body_fs:.1f}" fill="{body_col}">'
            f"{escape(line)}</text>"
        )

    text_body = "\n".join([title] + lines)
    exc_elems: list[dict[str, Any]] = [
        {
            "id": f"rect-{seed}",
            "type": "rectangle",
            "x": x,
            "y": y,
            "width": w,
            "height": h,
            "angle": 0,
            "strokeColor": stroke_col,
            "backgroundColor": fill_col,
            "fillStyle": "hachure",
            "strokeWidth": 2,
            "strokeStyle": "dashed" if dashed else "solid",
            "roughness": 1,
            "opacity": 100,
            "roundness": {"type": 3},
            "seed": abs(hash(seed)) % 1000000,
        },
        {
            "id": f"txt-{seed}",
            "type": "text",
            "x": x + 10,
            "y": y + 12,
            "width": w - 20,
            "height": h - 20,
            "angle": 0,
            "strokeColor": title_col,
            "backgroundColor": "transparent",
            "fillStyle": "solid",
            "strokeWidth": 1,
            "roughness": 1,
            "opacity": 100,
            "text": text_body,
            "fontSize": 15,
            "fontFamily": 5,
            "textAlign": "center",
            "verticalAlign": "middle",
            "seed": abs(hash(seed + "t")) % 1000000,
        },
    ]
    return svg, exc_elems


def _rough_diamond(
    *,
    cx: float,
    cy: float,
    w: float,
    h: float,
    tone: str,
    title: str,
    sub: str,
    seed: str,
) -> tuple[list[str], list[dict[str, Any]]]:
    fill_col, stroke_col, title_col, body_col = PALETTE[tone]
    fill_d, p1, p2 = _rough_diamond_paths(cx, cy, w, h, seed)
    svg = [
        f'  <path d="{fill_d}" fill="{fill_col}" opacity="0.98"/>',
        f'  <path d="{p1}" fill="none" stroke="{stroke_col}" stroke-width="2.0" stroke-linecap="round"/>',
        f'  <path d="{p2}" fill="none" stroke="{stroke_col}" stroke-width="1.15" stroke-linecap="round" opacity="0.58"/>',
        f'  <text x="{cx:.1f}" y="{cy - 3:.1f}" text-anchor="middle" font-family="{EXCALIFONT}" '
        f'font-size="13.2" font-weight="700" fill="{title_col}">{escape(title)}</text>',
        f'  <text x="{cx:.1f}" y="{cy + 14:.1f}" text-anchor="middle" font-family="{EXCALIFONT}" '
        f'font-size="11.2" fill="{body_col}">{escape(sub)}</text>',
    ]
    exc = [
        {
            "id": f"dia-{seed}",
            "type": "diamond",
            "x": cx - w / 2.0,
            "y": cy - h / 2.0,
            "width": w,
            "height": h,
            "angle": 0,
            "strokeColor": stroke_col,
            "backgroundColor": fill_col,
            "fillStyle": "hachure",
            "strokeWidth": 2,
            "roughness": 1,
            "opacity": 100,
            "seed": abs(hash(seed)) % 1000000,
        }
    ]
    return svg, exc


def _assemble_scene(
    *,
    w: int,
    h: int,
    kicker: str,
    title: str,
    parts: list[tuple[list[str], list[dict[str, Any]]]],
    extra_svg: list[str] | None = None,
) -> tuple[str, dict[str, Any]]:
    svg_lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        f'role="img" aria-label="{escape(title)}">',
        f"  <title>{escape(title)}</title>",
        # Clean Excalidraw dot-paper canvas backdrop
        "  <defs>",
        '    <pattern id="ex-dots" width="20" height="20" patternUnits="userSpaceOnUse">',
        '      <circle cx="2" cy="2" r="0.9" fill="#d0cdc4" opacity="0.7"/>',
        "    </pattern>",
        "  </defs>",
        f'  <rect x="0" y="0" width="{w}" height="{h}" rx="12" fill="#fdfcf8" stroke="#dcd9cf"/>',
        f'  <rect x="10" y="10" width="{w - 20}" height="{h - 20}" rx="8" fill="url(#ex-dots)"/>',
        f'  <text x="26" y="31" font-family="{MONO_FONT}" font-size="10.2" font-weight="700" '
        f'fill="#495057" letter-spacing="0.06em">{escape(kicker)}</text>',
        f'  <text x="26" y="55" font-family="{EXCALIFONT}" font-size="20.5" font-weight="700" '
        f'fill="#1e1e1c">{escape(title)}</text>',
    ]
    exc_elements: list[dict[str, Any]] = []
    for s_lines, e_list in parts:
        svg_lines.extend(s_lines)
        exc_elements.extend(e_list)
    if extra_svg:
        svg_lines.extend(extra_svg)
    svg_lines.append("</svg>")

    scene = {
        "type": "excalidraw",
        "version": 2,
        "source": "https://github.com/ashum9/oss-crs-remediation-eval",
        "elements": exc_elements,
        "appState": {
            "viewBackgroundColor": "#fdfcf8",
            "gridSize": 20,
        },
        "files": {},
    }
    return "\n".join(svg_lines), scene


def _build_flowchart_01_mongoose() -> tuple[str, dict[str, Any]]:
    """Excalidraw flowchart: How safety-only CBMC passed a buggy Arm 3 mongoose diff."""
    w, h = 920, 415
    parts = [
        _rough_box(
            x=24,
            y=82,
            w=198,
            h=82,
            tone="slate",
            title="1. Buggy Target Input",
            lines=["cesanta/mongoose (CWE-20)", "mg_parse_headers at 53d2356"],
            badge="ASan Crash",
            seed="f1-b1",
        ),
        _rough_box(
            x=262,
            y=82,
            w=246,
            h=82,
            tone="blue",
            title="2. Arm 3 (qwen2.5-coder:7b)",
            lines=["Generates plausible guard diff:", "if (i >= max_hdrs) return false;"],
            badge="Local Ollama",
            seed="f1-b2",
        ),
        _rough_box(
            x=552,
            y=82,
            w=214,
            h=82,
            tone="teal",
            title="3. Dynamic Oracle Run",
            lines=["Stage-0 clean diff check OK", "PoV + 7-header suite PASS"],
            badge="PASS",
            seed="f1-b3",
        ),
        _rough_diamond(
            cx=674,
            cy=248,
            w=228,
            h=102,
            tone="amber",
            title="4. Safety-Only CBMC?",
            sub="Only asserts bounds safety",
            seed="f1-d1",
        ),
        _rough_box(
            x=24,
            y=212,
            w=252,
            h=76,
            tone="violet",
            title="5. Manual Diff Inspection",
            lines=["Off-by-one bug spotted by eye", "Rejects exact MG_MAX_HTTP_HEADERS"],
            seed="f1-inspect",
        ),
        _rough_box(
            x=304,
            y=212,
            w=210,
            h=76,
            tone="red",
            title="FALSE PROOF Trap",
            lines=["0 / 21,174 checks fail (1.553s)", "Silently drops valid max_hdrs"],
            seed="f1-trap",
        ),
        _rough_box(
            x=24,
            y=318,
            w=426,
            h=74,
            tone="red",
            title="6A. Upgraded Completeness Oracle Verdict on Arm 3",
            lines=[
                "Requires both LF and CRLF exact max_hdrs acceptance",
                "Catches Arm 3 on 2 assertions (2/21,177 in 1.525s) + nc-18 (rc=-6)",
            ],
            badge="FAIL Caught",
            seed="f1-caught",
        ),
        _rough_box(
            x=484,
            y=318,
            w=412,
            h=74,
            tone="green",
            title="6B. Real Maintainer Fix (07e580d956)",
            lines=[
                "Same upgraded safety + completeness CBMC harness",
                "All assertions proved (0/21,221 in 1.548s) and 0 crashes",
            ],
            badge="0 / 21,221",
            seed="f1-real",
        ),
        _rough_arrow([(222, 123), (262, 123)], "f1-a1"),
        _rough_arrow([(508, 123), (552, 123)], "f1-a2"),
        _rough_arrow([(674, 164), (674, 197)], "f1-a3"),
        _rough_arrow(
            [(560, 248), (514, 248)],
            "f1-a4",
            color="#c92a2a",
            label="Safety only",
            label_pos=(546, 224),
            pill_bg="#fff5f5",
        ),
        _rough_arrow([(304, 250), (276, 250)], "f1-a5", color="#5f3dc4"),
        _rough_arrow(
            [(150, 288), (150, 318)],
            "f1-a6",
            color="#c92a2a",
            label="Arm 3 diff",
            label_pos=(212, 303),
            pill_bg="#fff5f5",
        ),
        _rough_arrow(
            [(788, 248), (842, 248), (842, 318)],
            "f1-a7",
            color="#2b8a3e",
            label="With completeness",
            label_pos=(828, 230),
            pill_bg="#ebfbee",
        ),
    ]
    return _assemble_scene(
        w=w,
        h=h,
        kicker="EXCALIDRAW FLOW 01 · WHY PLAUSIBLE PATCHES STILL FOOL SAFETY-ONLY PROOFS",
        title="The mongoose Surprise: How I Caught Arm 3 Rejecting Valid Inputs",
        parts=parts,
    )


def _build_flowchart_02_slicing() -> tuple[str, dict[str, Any]]:
    """Excalidraw flowchart: Full parser timeout vs LLDB + sliced CBMC catching partial fixes."""
    w, h = 920, 415
    parts = [
        _rough_box(
            x=24,
            y=152,
            w=176,
            h=96,
            tone="slate",
            title="Pinned C CVE + PoV",
            lines=["zlib CVE-2022-37434", "cJSON #800, minizip", "mongoose, cJSON #991/1065"],
            seed="f2-root",
        ),
        _rough_box(
            x=276,
            y=76,
            w=264,
            h=82,
            tone="red",
            title="Old Path: Monolithic CBMC",
            lines=["Runs CBMC across whole parser", "State explosion on inflate & skip_ws"],
            badge="TIMEOUT 12s",
            dashed=True,
            seed="f2-mono",
        ),
        _rough_box(
            x=576,
            y=76,
            w=318,
            h=82,
            tone="amber",
            title="Before Slicing: Only 3 / 6 Proved",
            lines=["zlib (12.013s) & cJSON #800 stall", "cJSON #1065 UAF needs heap alias model"],
            badge="3 / 6 ONLY",
            seed="f2-oldres",
        ),
        _rough_box(
            x=276,
            y=200,
            w=264,
            h=92,
            tone="blue",
            title="New Path: LLDB + Source Slice",
            lines=["Batch lldb auto-lines 5/6 CVEs", "Verbatim C slice keeps loop & guards"],
            badge="verify_mcp",
            seed="f2-slice",
        ),
        _rough_box(
            x=576,
            y=186,
            w=318,
            h=98,
            tone="green",
            title="5 / 6 Proved + Speedups",
            lines=[
                "zlib 1eb7682f: 0.436s (27.6x, 0/255)",
                "cJSON #800: 0.149s (80.6x, 0/133)",
                "cJSON #1065 stays honest NO_HARNESS",
            ],
            badge="5 / 6 PROVED",
            seed="f2-fast",
        ),
        _rough_box(
            x=276,
            y=316,
            w=618,
            h=78,
            tone="violet",
            title="Bonus Catch: Two Real Historical Upstream Partial Fixes Caught Post-PoV",
            lines=[
                "zlib first fix eff308af42 (passed PoV & example.c) -> NULL state->head->extra_len (6/261 FAIL + nc-17)",
                "minizip first fix c86c95d7e0 (passed PoV & suite) -> missing pNewHeader == NULL check (1/173 + UBSan)",
            ],
            badge="2 PARTIAL FIXES",
            seed="f2-partial",
        ),
        _rough_arrow(
            [(200, 178), (276, 117)],
            "f2-a1",
            color="#c92a2a",
            label="Full parser",
            label_pos=(226, 116),
            pill_bg="#fff5f5",
        ),
        _rough_arrow([(540, 117), (576, 117)], "f2-a2", color="#d9480f"),
        _rough_arrow(
            [(200, 224), (276, 246)],
            "f2-a3",
            color="#1864ab",
            label="Sliced",
            label_pos=(228, 258),
            pill_bg="#e7f5ff",
        ),
        _rough_arrow([(540, 240), (576, 236)], "f2-a4", color="#2b8a3e"),
        _rough_arrow(
            [(408, 292), (408, 316)],
            "f2-a5",
            color="#5f3dc4",
        ),
    ]
    return _assemble_scene(
        w=w,
        h=h,
        kicker="EXCALIDRAW FLOW 02 · SLICED VERIFICATION & REAL PARTIAL FIX CATCHES",
        title="How LLDB Localization + Source Slicing Lifted Proofs from 3/6 to 5/6",
        parts=parts,
    )


def _build_flowchart_03_architecture() -> tuple[str, dict[str, Any]]:
    """Excalidraw flowchart: Coordinator-Native (#648) 4-layer architecture + retry arc."""
    w, h = 920, 445
    parts = [
        _rough_box(
            x=24,
            y=78,
            w=242,
            h=78,
            tone="slate",
            title="L1A. Host & Preflight",
            lines=["ossf/oss-crs@39592dc YAMLs", "Blocks 0G mem (#568) & bad cpusets"],
            seed="f3-l1a",
        ),
        _rough_box(
            x=280,
            y=78,
            w=244,
            h=78,
            tone="slate",
            title="L1B. libCRS & builder-sidecar",
            lines=["apply-patch-build / run-pov", "Refuses empty test suites (#595)"],
            seed="f3-l1b",
        ),
        _rough_box(
            x=538,
            y=78,
            w=236,
            h=78,
            tone="blue",
            title="L1C. #310 SARIF & LiteLLM",
            lines=["correlationGuid + SQLite index", "Ollama 7B or Meta meta/muse-*"],
            seed="f3-l1c",
        ),
        _rough_box(
            x=24,
            y=184,
            w=750,
            h=66,
            tone="teal",
            title="LAYER 2 · Standalone verify_mcp Sidecar (http://verify_mcp:3102/mcp, python3 -I)",
            lines=[
                "7 tools: lldb_crash_slice | cbmc_verify | verify_patch_integrity | check_test_identity | sarif | verdict | clang_sa",
                "Security: --workspace-root confinement, 2 MiB body cap, strict symbol regex, CBMC flag allowlist",
            ],
            badge="MCPRegistry OK",
            seed="f3-l2",
        ),
        _rough_box(
            x=24,
            y=276,
            w=176,
            h=78,
            tone="amber",
            title="Gate 1: Stage-0",
            lines=["Strict git apply guard", "Blocks tests/ & NDEBUG"],
            seed="f3-g1",
        ),
        _rough_box(
            x=214,
            y=276,
            w=178,
            h=78,
            tone="blue",
            title="Gate 2: Dyn + #675",
            lines=["ASan/UBSan PoV + suite", "Checks Unity/CTest names"],
            seed="f3-g2",
        ),
        _rough_box(
            x=406,
            y=276,
            w=178,
            h=78,
            tone="violet",
            title="Gate 3: Re-Attack #677",
            lines=["trace-pc-guard mutator", "User-frame blame (0 FP)"],
            seed="f3-g3",
        ),
        _rough_box(
            x=598,
            y=276,
            w=176,
            h=78,
            tone="green",
            title="Gate 4: LLDB + CBMC",
            lines=["Batch lldb lines (5/6)", "Sliced completeness proof"],
            seed="f3-g4",
        ),
        _rough_box(
            x=24,
            y=374,
            w=750,
            h=54,
            tone="green",
            title="LAYER 4 · #648 Typed Artifacts (6 JSON Schemas, 17 Linked Records)",
            lines=[
                "Emits PASS_FORMALLY_PROVED winner by diff SHA-256 & churn, OR counterexamples to loops.patch_retry"
            ],
            seed="f3-l4",
        ),
        _rough_arrow([(402, 156), (402, 184)], "f3-a1"),
        _rough_arrow([(112, 250), (112, 276)], "f3-a2"),
        _rough_arrow([(303, 250), (303, 276)], "f3-a3"),
        _rough_arrow([(495, 250), (495, 276)], "f3-a4"),
        _rough_arrow([(686, 250), (686, 276)], "f3-a5"),
        _rough_arrow([(200, 315), (214, 315)], "f3-a6"),
        _rough_arrow([(392, 315), (406, 315)], "f3-a7"),
        _rough_arrow([(584, 315), (598, 315)], "f3-a8"),
        _rough_arrow([(399, 354), (399, 374)], "f3-a9"),
        _rough_arrow(
            [(774, 401), (866, 401), (866, 117), (774, 117)],
            "f3-retry",
            color="#d9480f",
            dashed=True,
            label="loops.patch_retry",
            label_pos=(848, 258),
            pill_bg="#fff9db",
        ),
    ]
    return _assemble_scene(
        w=w,
        h=h,
        kicker="EXCALIDRAW FLOW 03 · SYSTEM ARCHITECTURE INTEGRATING #648 & #310 & verify_mcp",
        title="4-Layer Coordinator-Native Validation & Retry Architecture",
        parts=parts,
    )


def _build_flowchart_04_roadmap() -> tuple[str, dict[str, Any]]:
    """Excalidraw flowchart: 12-week plan from Linux Docker bring-up to 100+ target benchmark."""
    w, h = 920, 325
    parts = [
        _rough_box(
            x=24,
            y=92,
            w=192,
            h=142,
            tone="slate",
            title="Weeks 1 & 2",
            lines=[
                "Linux x86_64 Docker bring-up",
                "Catalog 30+ C/C++ CVEs",
                "Align #648 & #310 with SIG",
                "Real LiteLLM spend logs",
            ],
            badge="$0-$50",
            seed="f4-w1",
        ),
        _rough_box(
            x=248,
            y=92,
            w=200,
            h=142,
            tone="blue",
            title="Weeks 3 & 4",
            lines=[
                "Standalone #648 validator",
                "libCRS test identity (#675)",
                "trace-pc-guard re-attack (#677)",
                "0% false rejects across 15+ CVEs",
            ],
            badge="nc-01..18",
            seed="f4-w2",
        ),
        _rough_box(
            x=480,
            y=92,
            w=200,
            h=142,
            tone="violet",
            title="Weeks 5 & 6 (Midterm)",
            lines=[
                "Auto AST + LLDB/GDB slicing",
                "Gen safety+completeness CBMC",
                "Wire loops.patch_retry loop",
                "Cut 12s timeouts by >= 60%",
            ],
            badge="Auto-Slice",
            seed="f4-w3",
        ),
        _rough_box(
            x=712,
            y=92,
            w=184,
            h=142,
            tone="green",
            title="Weeks 7 to 12",
            lines=[
                "100+ CRSBench/ARVO 3-arm",
                "Ollama vs meta/muse-*",
                "oss-crs-actions SHA-pin CI",
                "CC BY 4.0 report + SIG talk",
            ],
            badge="~$650-$800",
            seed="f4-w4",
        ),
        _rough_box(
            x=24,
            y=252,
            w=872,
            h=50,
            tone="amber",
            title="Compute Backing Already Validated: Local Ollama + $1,000 Meta Model API (meta/muse-*)",
            lines=[
                "Uses active meta/ prefix (skipping retired meta_llama/ null pricing) so llm_budget stays accurate across 100+ runs"
            ],
            seed="f4-note",
        ),
        _rough_arrow([(218, 163), (250, 163)], "f4-a1"),
        _rough_arrow([(448, 163), (480, 163)], "f4-a2"),
        _rough_arrow([(680, 163), (712, 163)], "f4-a3"),
        _rough_arrow([(580, 234), (580, 252)], "f4-a4", color="#d9480f", dashed=True),
    ]
    return _assemble_scene(
        w=w,
        h=h,
        kicker="EXCALIDRAW FLOW 04 · 12-WEEK LFX DELIVERY PLAN (JAN 18 TO APR 9, 2027)",
        title="From Local macOS Prototype to 100+ Target Linux CRSBench Benchmark",
        parts=parts,
    )


EXCALIDRAW_FLOWS: list[dict[str, Any]] = [
    {
        "id": "01-mongoose-completeness-story",
        "title": "01 · How Safety-Only CBMC Passed a Buggy mongoose Patch",
        "summary": "Why Arm 3 passed 0/21,174 safety checks, then failed once exact MG_MAX_HTTP_HEADERS completeness assertions were added.",
        "builder": _build_flowchart_01_mongoose,
    },
    {
        "id": "02-lldb-cbmc-slicing-pipeline",
        "title": "02 · Batch LLDB + Source Slicing (3/6 to 5/6) & Partial Fixes",
        "summary": "Replacing 12s whole-parser timeouts with 0.436s/0.149s verbatim slices and catching zlib eff308af42 + minizip c86c95d7e0.",
        "builder": _build_flowchart_02_slicing,
    },
    {
        "id": "03-4layer-coordinator-architecture",
        "title": "03 · Coordinator-Native (#648) 4-Layer Architecture & verify_mcp",
        "summary": "Upstream host + isolated verify_mcp sidecar + 4 calibrated gates + #648 typed schemas feeding loops.patch_retry.",
        "builder": _build_flowchart_03_architecture,
    },
    {
        "id": "04-12week-mentorship-roadmap",
        "title": "04 · 12-Week LFX Roadmap (Linux Bring-Up to 100+ Target Study)",
        "summary": "Two-phase bring-up, automated AST+LLDB slicing at midterm, and 100+ CRSBench/ARVO evaluation on Ollama & Meta Muse.",
        "builder": _build_flowchart_04_roadmap,
    },
]


def generate_excalidraw_flowcharts(
    out_dir: Path,
) -> list[dict[str, str]]:
    """Write `.svg` and `.excalidraw` files for all 4 flowcharts deterministically."""
    out_dir.mkdir(parents=True, exist_ok=True)
    generated: list[dict[str, str]] = []
    for spec in EXCALIDRAW_FLOWS:
        svg_text, scene = spec["builder"]()
        svg_path = out_dir / f"{spec['id']}.svg"
        ex_path = out_dir / f"{spec['id']}.excalidraw"
        svg_path.write_text(svg_text + "\n", encoding="utf-8")
        ex_path.write_text(
            json.dumps(scene, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        generated.append(
            {
                "id": spec["id"],
                "title": spec["title"],
                "summary": spec["summary"],
                "svg": f"excalidraw/{svg_path.name}",
                "excalidraw": f"excalidraw/{ex_path.name}",
            }
        )
    return generated
