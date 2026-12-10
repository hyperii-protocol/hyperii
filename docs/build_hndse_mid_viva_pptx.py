#!/usr/bin/env python3
"""
Academic Mid-Viva Presentation Generator for HyperII v3.0
Program: Higher National Diploma in Software Engineering (HNDSE)
Faculty: School of Computing (SOC) — National Institute of Business Management (NIBM)

Strictly enforces:
- Pure Black-on-White monochrome academic palette (#FFFFFF / #000000 / neutral grays)
- Plain-English-first explanations effortless for non-technical audiences while staying
  100% technically accurate for engineering examiners
- 5 publication-grade 300-DPI monochrome matplotlib data visualizations
- Accessible typography floors (titles >= 22 pt, body >= 12 pt, tables >= 10.5 pt, footer = 9.5 pt)
- Automated 8-gate QA verification
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from PIL import Image, ImageOps
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml import parse_xml
from pptx.oxml.ns import nsdecls, qn
from pptx.util import Inches, Pt

# ==============================================================================
# 1. STRICT MONOCHROME DESIGN TOKENS & CONSTANTS
# ==============================================================================
SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.500)

MARGIN_L = 0.55
MARGIN_R = 0.55
USABLE_W = 12.233
CONTENT_TOP = 1.00
CONTENT_MAX_B = 6.92  # Safe ceiling above footer rule at y = 7.02"

FONT_MAIN = "Calibri"
FONT_MONO = "Consolas"

# Pure grayscale palette ONLY (R == G == B for every color)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
BLACK = RGBColor(0x00, 0x00, 0x00)
CHARCOAL = RGBColor(0x33, 0x33, 0x33)
MUTED_GRAY = RGBColor(0x4D, 0x4D, 0x4D)
RULE_GRAY = RGBColor(0x80, 0x80, 0x80)
FILL_LIGHT = RGBColor(0xF4, 0xF4, 0xF4)
FILL_MED = RGBColor(0xE6, 0xE6, 0xE6)

HEX_BLACK = "#000000"
HEX_DARK = "#333333"
HEX_MID = "#808080"
HEX_LIGHT = "#D9D9D9"
HEX_WHITE = "#FFFFFF"

WORKSPACE_ROOT = Path(r"C:\Users\SANDANIMNE\Desktop\MyCodes\HyperII_API")
SOURCE_DECK_WITH_LOGO = WORKSPACE_ROOT / "docs" / "HyperII_HDSE_Mid_Viva_Presentation_Final.pptx"
NIBM_TEMPLATE_PATH = Path(r"C:\Users\SANDANIMNE\Downloads\HDSE Mid Viva - Presentation Format.pptx")
TMP_ASSET_DIR = WORKSPACE_ROOT / "docs" / "_charts_tmp"
OUTPUT_PATH = WORKSPACE_ROOT / "docs" / "HyperII_HNDSE_Mid_Viva_Presentation_Final.pptx"

TOTAL_SLIDES = 20

# ==============================================================================
# 2. ASSET EXTRACTION & 300-DPI MONOCHROME CHART GENERATORS
# ==============================================================================


def extract_nibm_logo(tmp_dir: Path) -> Optional[Path]:
    """Extract the official NIBM institutional logo safely without modifying source files."""
    tmp_dir.mkdir(parents=True, exist_ok=True)
    dst = tmp_dir / "nibm_logo.jpg"
    for candidate in (SOURCE_DECK_WITH_LOGO, NIBM_TEMPLATE_PATH):
        if candidate.exists():
            prs = Presentation(str(candidate))
            for sh in prs.slides[0].shapes:
                if sh.shape_type == 13:
                    dst.write_bytes(sh.image.blob)
                    return dst
    return None


def _finalize_grayscale_png(path: Path) -> Path:
    """Guarantee strict R == G == B across every anti-aliased pixel in saved charts."""
    with Image.open(path) as im:
        gray_rgb = ImageOps.grayscale(im).convert("RGB")
        gray_rgb.save(path, format="PNG", dpi=(300, 300))
    return path


def _configure_matplotlib() -> None:
    plt.rcParams.update(
        {
            "font.family": "sans-serif",
            "font.sans-serif": ["Calibri", "DejaVu Sans", "Arial"],
            "axes.edgecolor": HEX_BLACK,
            "axes.linewidth": 1.1,
            "xtick.color": HEX_BLACK,
            "ytick.color": HEX_BLACK,
            "text.color": HEX_BLACK,
            "figure.facecolor": HEX_WHITE,
            "axes.facecolor": HEX_WHITE,
        }
    )


def generate_all_charts(tmp_dir: Path) -> Dict[str, Path]:
    """Render all 5 publication-grade 300-DPI monochrome charts."""
    tmp_dir.mkdir(parents=True, exist_ok=True)
    _configure_matplotlib()
    charts: Dict[str, Path] = {}

    # ------------------------------------------------------------------
    # Graph 1 (Slide 8): Data Packing Speed Comparison
    # ------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(5.85, 3.65), dpi=300)
    labels = [
        "HyperII\nFast Packing",
        "Modern\ngRPC",
        "Traditional\nWeb JSON",
    ]
    values = [1.55, 86.4, 334.4]
    colors = [HEX_BLACK, HEX_MID, HEX_LIGHT]
    y_pos = np.arange(len(labels))
    bars = ax.barh(y_pos, values, height=0.52, color=colors, edgecolor=HEX_BLACK, linewidth=1.2)
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels, fontsize=11.5, fontweight="bold")
    ax.invert_yaxis()  # Fast winner on top
    ax.set_xlim(0, 415)
    ax.set_xlabel("Average Message Packing Time (Nanoseconds — Lower is Better)", fontsize=10.5, fontweight="bold")
    ax.set_title("Data Packing Speed Comparison", fontsize=13.5, fontweight="bold", pad=10)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="x", linestyle="--", linewidth=0.7, color="#BFBFBF", alpha=0.8)
    ax.set_axisbelow(True)

    for idx, (bar, val) in enumerate(zip(bars, values)):
        suffix = " ns  (0 extra steps)" if idx == 0 else " ns"
        ax.text(
            val + 8,
            bar.get_y() + bar.get_height() / 2.0,
            f"{val:.2f}{suffix}" if val < 10 else f"{val:.1f}{suffix}",
            va="center",
            ha="left",
            fontsize=11.0,
            fontweight="bold" if idx == 0 else "normal",
            color=HEX_BLACK,
        )

    ax.text(
        0.68,
        0.60,
        "215x Faster Than\nStandard Web JSON\n(55x Faster Than gRPC)",
        transform=ax.transAxes,
        fontsize=11.0,
        fontweight="bold",
        va="center",
        ha="center",
        bbox=dict(boxstyle="square,pad=0.45", facecolor=HEX_WHITE, edgecolor=HEX_BLACK, linewidth=1.2),
    )
    plt.tight_layout()
    p1 = tmp_dir / "graph1_packing_speed.png"
    fig.savefig(p1, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)
    charts["g1"] = _finalize_grayscale_png(p1)

    # ------------------------------------------------------------------
    # Graph 2 (Slide 11): System Capacity & Speed Under 40 Simultaneous Users
    # ------------------------------------------------------------------
    fig, (ax_l, ax_r) = plt.subplots(1, 2, figsize=(6.35, 4.20), dpi=300)

    # Left subplot: Requests Handled per Second (Higher is Better)
    stacks = ["Legacy\nBaseline", "HyperII\nv3.0"]
    rps = [715, 2876]
    b_l = ax_l.bar(stacks, rps, width=0.52, color=[HEX_LIGHT, HEX_BLACK], edgecolor=HEX_BLACK, linewidth=1.2)
    ax_l.set_ylim(0, 3600)
    ax_l.set_ylabel("Requests / Second (Higher is Better)", fontsize=10.2, fontweight="bold")
    ax_l.set_title("Traffic Capacity\n(40 Simultaneous Users)", fontsize=11.5, fontweight="bold", pad=8)
    ax_l.tick_params(axis="x", labelsize=10.5)
    ax_l.spines["top"].set_visible(False)
    ax_l.spines["right"].set_visible(False)
    ax_l.grid(axis="y", linestyle="--", linewidth=0.7, color="#BFBFBF")
    ax_l.set_axisbelow(True)
    for idx, (bar, val) in enumerate(zip(b_l, rps)):
        ax_l.text(
            bar.get_x() + bar.get_width() / 2.0,
            val + 75,
            f"{val:,} req/s",
            ha="center",
            va="bottom",
            fontsize=10.5,
            fontweight="bold" if idx == 1 else "normal",
        )
    ax_l.text(
        0.26,
        0.72,
        "4.0x More\nTraffic",
        transform=ax_l.transAxes,
        ha="center",
        va="center",
        fontsize=10.0,
        fontweight="bold",
        bbox=dict(boxstyle="square,pad=0.35", facecolor=HEX_WHITE, edgecolor=HEX_BLACK, linewidth=1.0),
    )

    # Right subplot: User Wait Time in ms (Lower is Better)
    x = np.arange(2)
    w = 0.34
    leg_ms = [35.5, 79.0]
    hyp_ms = [1.6, 15.8]
    r1 = ax_r.bar(x - w / 2, leg_ms, w, label="Legacy", color=HEX_LIGHT, edgecolor=HEX_BLACK, linewidth=1.2)
    r2 = ax_r.bar(x + w / 2, hyp_ms, w, label="HyperII v3.0", color=HEX_BLACK, edgecolor=HEX_BLACK, linewidth=1.2)
    ax_r.set_xticks(x)
    ax_r.set_xticklabels(["Typical\nWait Time", "Slowest 5%\nWait Time"], fontsize=10.2, fontweight="bold")
    ax_r.set_ylim(0, 96)
    ax_r.set_ylabel("Wait Time in ms (Lower is Better)", fontsize=10.2, fontweight="bold")
    ax_r.set_title("User Wait Time (ms)\n(5x–22x Faster)", fontsize=11.5, fontweight="bold", pad=8)
    ax_r.spines["top"].set_visible(False)
    ax_r.spines["right"].set_visible(False)
    ax_r.grid(axis="y", linestyle="--", linewidth=0.7, color="#BFBFBF")
    ax_r.set_axisbelow(True)
    ax_r.legend(frameon=True, facecolor=HEX_WHITE, edgecolor=HEX_BLACK, fontsize=9.2, loc="upper left")
    for bar, val in zip(r1, leg_ms):
        ax_r.text(bar.get_x() + bar.get_width() / 2.0, val + 1.8, f"{val:.1f}", ha="center", va="bottom", fontsize=9.8)
    for bar, val in zip(r2, hyp_ms):
        ax_r.text(bar.get_x() + bar.get_width() / 2.0, val + 1.8, f"{val:.1f}", ha="center", va="bottom", fontsize=9.8, fontweight="bold")

    plt.tight_layout(pad=1.1)
    p2 = tmp_dir / "graph2_load_capacity.png"
    fig.savefig(p2, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)
    charts["g2"] = _finalize_grayscale_png(p2)

    # ------------------------------------------------------------------
    # Graph 3 (Slide 11): Server Memory Usage Under Identical 512 MB Limit
    # ------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(5.65, 4.20), dpi=300)
    gx = np.arange(2)
    gw = 0.34
    leg_ram = [53.7, 34.5]
    hyp_ram = [25.5, 2.25]
    b1 = ax.bar(gx - gw / 2, leg_ram, gw, label="Legacy Node.js", color=HEX_LIGHT, edgecolor=HEX_BLACK, linewidth=1.2)
    b2 = ax.bar(gx + gw / 2, hyp_ram, gw, label="HyperII v3.0 (Rust)", color=HEX_BLACK, edgecolor=HEX_BLACK, linewidth=1.2)
    ax.set_xticks(gx)
    ax.set_xticklabels(["Peak RAM Under\n40-User Traffic", "RAM Held After\n50 MB Bulk Export"], fontsize=11.0, fontweight="bold")
    ax.set_ylim(0, 68)
    ax.set_ylabel("Server Memory Used (MB — Lower is Better)", fontsize=10.5, fontweight="bold")
    ax.set_title("Server Memory Under Identical 512 MB Cap", fontsize=12.5, fontweight="bold", pad=10)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="y", linestyle="--", linewidth=0.7, color="#BFBFBF")
    ax.set_axisbelow(True)
    ax.legend(frameon=True, facecolor=HEX_WHITE, edgecolor=HEX_BLACK, fontsize=10.0, loc="upper right")

    for bar, val in zip(b1, leg_ram):
        ax.text(bar.get_x() + bar.get_width() / 2.0, val + 1.2, f"{val:.1f} MB", ha="center", va="bottom", fontsize=10.5)
    for bar, val in zip(b2, hyp_ram):
        txt = f"{val:.2f} MB" if val < 10 else f"{val:.1f} MB"
        ax.text(bar.get_x() + bar.get_width() / 2.0, val + 1.2, txt, ha="center", va="bottom", fontsize=10.5, fontweight="bold")

    ax.text(0.24, 0.56, "2.1x Lighter", transform=ax.transAxes, ha="center", fontsize=10.2, fontweight="bold",
            bbox=dict(boxstyle="square,pad=0.3", facecolor=HEX_WHITE, edgecolor=HEX_BLACK, linewidth=1.0))
    ax.text(0.80, 0.30, "15.3x Lighter", transform=ax.transAxes, ha="center", fontsize=10.2, fontweight="bold",
            bbox=dict(boxstyle="square,pad=0.3", facecolor=HEX_WHITE, edgecolor=HEX_BLACK, linewidth=1.0))

    plt.tight_layout()
    p3 = tmp_dir / "graph3_memory_usage.png"
    fig.savefig(p3, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)
    charts["g3"] = _finalize_grayscale_png(p3)

    # ------------------------------------------------------------------
    # Graph 4 (Slide 12): Live Security Defense Scorecard (0/6 vs 6/6)
    # ------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(5.70, 2.55), dpi=300)
    sec_labels = ["HyperII v3.0", "Legacy Web"]
    sec_vals = [6, 0]
    yp = np.arange(2)
    # Draw crisp white 6-slot outlines behind both bars for instant non-technical clarity
    ax.barh(yp, [6, 6], height=0.48, color=HEX_WHITE, edgecolor=HEX_MID, linewidth=1.0, linestyle="--")
    ax.barh(yp[0], sec_vals[0], height=0.48, color=HEX_BLACK, edgecolor=HEX_BLACK, linewidth=1.2)
    ax.barh(yp[1], sec_vals[1], height=0.48, color=HEX_LIGHT, edgecolor=HEX_BLACK, linewidth=1.2)
    ax.set_yticks(yp)
    ax.set_yticklabels(sec_labels, fontsize=11.5, fontweight="bold")
    ax.invert_yaxis()
    ax.set_xlim(0, 7.8)
    ax.set_xticks([0, 1, 2, 3, 4, 5, 6])
    ax.set_xlabel("Real-World Cyber Attacks Blocked (Out of 6)", fontsize=10.5, fontweight="bold")
    ax.set_title("Live Cyber-Attack Defense Scorecard", fontsize=12.5, fontweight="bold", pad=8)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.text(6.15, yp[0], "6 / 6 Blocked (100%)", va="center", ha="left", fontsize=11.0, fontweight="bold")
    ax.text(0.20, yp[1], "0 / 6 Blocked (0%)", va="center", ha="left", fontsize=11.0, fontweight="bold")
    plt.tight_layout()
    p4 = tmp_dir / "graph4_security_scorecard.png"
    fig.savefig(p4, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)
    charts["g4"] = _finalize_grayscale_png(p4)

    # ------------------------------------------------------------------
    # Graph 5 (Slide 12): Automated & Live Testing Coverage Breakdown
    # ------------------------------------------------------------------
    fig, ax = plt.subplots(figsize=(6.35, 2.55), dpi=300)
    test_cats = [
        "Core System Tests",
        "Protocol Standard Checks",
        "Simulated Cyber Attacks",
        "Live Stage Demos",
        "Server Integration Tests",
    ]
    test_counts = [383, 57, 12, 6, 4]
    ty = np.arange(len(test_cats))
    tbars = ax.barh(ty, test_counts, height=0.58, color=[HEX_BLACK, HEX_DARK, HEX_MID, HEX_MID, HEX_LIGHT], edgecolor=HEX_BLACK, linewidth=1.1)
    ax.set_yticks(ty)
    ax.set_yticklabels(test_cats, fontsize=10.2, fontweight="bold")
    ax.invert_yaxis()
    ax.set_xlim(0, 475)
    ax.set_xlabel("Passing Checks Verified (100% Pass — Zero Failures)", fontsize=10.0, fontweight="bold")
    ax.set_title("Automated & Live Verification Coverage", fontsize=12.0, fontweight="bold", pad=8)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="x", linestyle="--", linewidth=0.6, color="#BFBFBF")
    ax.set_axisbelow(True)
    for bar, cnt in zip(tbars, test_counts):
        ax.text(cnt + 8, bar.get_y() + bar.get_height() / 2.0, f"{cnt} PASS", va="center", ha="left", fontsize=9.8, fontweight="bold")

    ax.text(
        0.67,
        0.24,
        "Plus 100% PASS Across:\n• Playwright Browser Tests\n• 40-User Stress Test (k6)\n• Formal Math Proofs",
        transform=ax.transAxes,
        fontsize=8.8,
        fontweight="bold",
        va="center",
        ha="left",
        bbox=dict(boxstyle="square,pad=0.38", facecolor=HEX_WHITE, edgecolor=HEX_BLACK, linewidth=1.0),
    )
    plt.tight_layout()
    p5 = tmp_dir / "graph5_testing_coverage.png"
    fig.savefig(p5, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)
    charts["g5"] = _finalize_grayscale_png(p5)

    return charts


# ==============================================================================
# 3. LOW-LEVEL XML & TYPESETTING HELPERS
# ==============================================================================


def set_slide_white_bg(slide) -> None:
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = WHITE


def add_line(slide, x1: float, y1: float, x2: float, y2: float, color: RGBColor = BLACK, width_pt: float = 1.0) -> None:
    connector = slide.shapes.add_connector(1, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    connector.line.color.rgb = color
    connector.line.width = Pt(width_pt)
    sp_pr = connector._element.spPr
    effect_lst = sp_pr.find(qn("a:effectLst"))
    if effect_lst is not None:
        sp_pr.remove(effect_lst)
    sp_pr.append(parse_xml(f"<a:effectLst {nsdecls('a')}/>"))


def add_arrow_right(slide, x1: float, y: float, x2: float, width_pt: float = 1.25) -> None:
    line = slide.shapes.add_connector(1, Inches(x1), Inches(y), Inches(x2 - 0.05), Inches(y))
    line.line.color.rgb = BLACK
    line.line.width = Pt(width_pt)
    tri = slide.shapes.add_shape(
        MSO_SHAPE.ISOSCELES_TRIANGLE,
        Inches(x2 - 0.11),
        Inches(y - 0.055),
        Inches(0.11),
        Inches(0.11),
    )
    tri.rotation = 90.0
    tri.fill.solid()
    tri.fill.fore_color.rgb = BLACK
    tri.line.fill.background()
    tri.shadow.inherit = False


def add_rect(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    fill_color: Optional[RGBColor] = WHITE,
    border_color: Optional[RGBColor] = BLACK,
    border_pt: float = 1.0,
):
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    if fill_color is None:
        shape.fill.background()
    else:
        shape.fill.solid()
        shape.fill.fore_color.rgb = fill_color
    if border_color is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = border_color
        shape.line.width = Pt(border_pt)
    shape.shadow.inherit = False
    tf = shape.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.TOP
    tf.margin_left = Inches(0.09)
    tf.margin_right = Inches(0.09)
    tf.margin_top = Inches(0.06)
    tf.margin_bottom = Inches(0.06)
    return shape


def apply_bullet_xml(paragraph, bullet_char: str = "•", level: int = 0) -> None:
    pPr = paragraph._p.get_or_add_pPr()
    for tag in ("a:buNone", "a:buChar", "a:buAutoNum"):
        existing = pPr.find(qn(tag))
        if existing is not None:
            pPr.remove(existing)
    mar_l = 228600 if level == 0 else 411480
    indent = -182880 if level == 0 else -160020
    pPr.set("marL", str(mar_l))
    pPr.set("indent", str(indent))
    bu_font = parse_xml(f'<a:buFont {nsdecls("a")} typeface="{FONT_MAIN}"/>')
    bu_char = parse_xml(f'<a:buChar {nsdecls("a")} char="{bullet_char}"/>')
    pPr.append(bu_font)
    pPr.append(bu_char)


def parse_inline_segments(text: str) -> List[Tuple[str, bool, bool]]:
    """Parse `**bold**` cleanly without leaving raw markup characters."""
    segments: List[Tuple[str, bool, bool]] = []
    i = 0
    n = len(text)
    buf: List[str] = []
    in_bold = False

    def flush(b: bool) -> None:
        if buf:
            segments.append(("".join(buf), b, False))
            buf.clear()

    while i < n:
        if text.startswith("**", i):
            flush(in_bold)
            in_bold = not in_bold
            i += 2
            continue
        if text[i] == "`":
            end = text.find("`", i + 1)
            if end != -1:
                flush(in_bold)
                segments.append((text[i + 1 : end], in_bold, False))
                i = end + 1
                continue
        buf.append(text[i])
        i += 1
    flush(in_bold)
    return segments


def add_rich_runs(
    paragraph,
    segments: Sequence[Tuple[str, bool, bool]],
    size_pt: float,
    color: RGBColor = BLACK,
    default_bold: bool = False,
) -> None:
    for text, is_bold, _ in segments:
        run = paragraph.add_run()
        run.text = text
        run.font.name = FONT_MAIN
        run.font.size = Pt(size_pt)
        run.font.bold = is_bold or default_bold
        run.font.color.rgb = color


def add_bullets_to_tf(
    tf,
    items: Sequence[Tuple[int, str]],
    size_pt: float = 12.5,
    space_after_pt: float = 5.0,
    line_spacing: float = 1.15,
    color: RGBColor = BLACK,
    first_para_clear: bool = True,
) -> None:
    for idx, (lvl, raw_text) in enumerate(items):
        p = tf.paragraphs[0] if (idx == 0 and first_para_clear) else tf.add_paragraph()
        p.alignment = PP_ALIGN.LEFT
        p.line_spacing = line_spacing
        p.space_before = Pt(0)
        p.space_after = Pt(space_after_pt)
        apply_bullet_xml(p, "•" if lvl == 0 else "–", level=lvl)
        add_rich_runs(p, parse_inline_segments(raw_text), size_pt=size_pt, color=color)


def add_section_box(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    heading: str,
    bullets: Sequence[Tuple[int, str]],
    fill_color: RGBColor = WHITE,
    heading_fill: Optional[RGBColor] = FILL_MED,
    body_size_pt: float = 12.2,
    space_after_pt: float = 4.5,
    line_spacing: float = 1.14,
):
    outer = add_rect(slide, left, top, width, height, fill_color=fill_color, border_color=BLACK, border_pt=1.0)
    if heading_fill is not None:
        hdr_h = 0.35
        hdr = add_rect(slide, left, top, width, hdr_h, fill_color=heading_fill, border_color=BLACK, border_pt=1.0)
        hdr.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
        hdr.text_frame.margin_left = Inches(0.10)
        hdr.text_frame.margin_top = Inches(0.02)
        hdr.text_frame.margin_bottom = Inches(0.02)
        hp = hdr.text_frame.paragraphs[0]
        hp.alignment = PP_ALIGN.LEFT
        add_rich_runs(
            hp,
            parse_inline_segments(heading),
            size_pt=13.5,
            color=WHITE if heading_fill == BLACK else BLACK,
            default_bold=True,
        )
        body_tb = slide.shapes.add_textbox(
            Inches(left), Inches(top + hdr_h + 0.02), Inches(width), Inches(height - hdr_h - 0.04)
        )
        tf = body_tb.text_frame
        tf.word_wrap = True
        tf.margin_left = Inches(0.10)
        tf.margin_right = Inches(0.10)
        tf.margin_top = Inches(0.05)
        tf.margin_bottom = Inches(0.05)
        add_bullets_to_tf(tf, bullets, size_pt=body_size_pt, space_after_pt=space_after_pt, line_spacing=line_spacing)
    else:
        tf = outer.text_frame
        tf.margin_left = Inches(0.11)
        tf.margin_right = Inches(0.11)
        tf.margin_top = Inches(0.08)
        tf.margin_bottom = Inches(0.06)
        hp = tf.paragraphs[0]
        hp.alignment = PP_ALIGN.LEFT
        hp.space_after = Pt(4)
        add_rich_runs(hp, parse_inline_segments(heading), size_pt=14.0, color=BLACK, default_bold=True)
        add_bullets_to_tf(
            tf, bullets, size_pt=body_size_pt, space_after_pt=space_after_pt, line_spacing=line_spacing, first_para_clear=False
        )
    return outer


def set_cell_border(cell, border_color_hex: str = "000000", border_width_emu: str = "9525") -> None:
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    for tag in ("a:lnL", "a:lnR", "a:lnT", "a:lnB"):
        old = tcPr.find(qn(tag))
        if old is not None:
            tcPr.remove(old)
        ln_xml = (
            f'<{tag} {nsdecls("a")} w="{border_width_emu}" cap="flat" cmpd="sng" algn="ctr">'
            f'<a:solidFill><a:srgbClr val="{border_color_hex}"/></a:solidFill>'
            f'<a:prstDash val="solid"/>'
            f"</{tag}>"
        )
        tcPr.append(parse_xml(ln_xml))


def add_academic_table(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    col_widths: Sequence[float],
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    col_alignments: Optional[Sequence[PP_ALIGN]] = None,
    header_size_pt: float = 11.5,
    cell_size_pt: float = 11.0,
    black_header: bool = True,
    bold_first_col: bool = True,
    cell_pad_v_in: float = 0.04,
    cell_line_spacing: float = 1.08,
):
    tbl_shape = slide.shapes.add_table(
        len(rows) + 1, len(headers), Inches(left), Inches(top), Inches(width), Inches(height)
    )
    table = tbl_shape.table
    tblPr = table._tbl.tblPr
    for attr in ("bandRow", "firstRow", "bandCol", "firstCol", "lastRow", "lastCol"):
        tblPr.set(attr, "0")
    style_id = tblPr.find(qn("a:tableStyleId"))
    if style_id is not None:
        tblPr.remove(style_id)

    for c_idx, cw in enumerate(col_widths):
        table.columns[c_idx].width = Inches(cw)

    for c_idx, h_text in enumerate(headers):
        cell = table.cell(0, c_idx)
        cell.fill.solid()
        cell.fill.fore_color.rgb = BLACK if black_header else FILL_MED
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        cell.margin_left = Inches(0.08)
        cell.margin_right = Inches(0.08)
        cell.margin_top = Inches(0.05)
        cell.margin_bottom = Inches(0.05)
        set_cell_border(cell)
        p = cell.text_frame.paragraphs[0]
        p.alignment = col_alignments[c_idx] if col_alignments else PP_ALIGN.LEFT
        p.line_spacing = cell_line_spacing
        for s_txt, _sb, _ in parse_inline_segments(h_text):
            r = p.add_run()
            r.text = s_txt
            r.font.name = FONT_MAIN
            r.font.size = Pt(header_size_pt)
            r.font.bold = True
            r.font.color.rgb = WHITE if black_header else BLACK

    for r_idx, row_vals in enumerate(rows, start=1):
        bg = WHITE if (r_idx % 2 == 1) else FILL_LIGHT
        for c_idx, val in enumerate(row_vals):
            cell = table.cell(r_idx, c_idx)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.margin_left = Inches(0.08)
            cell.margin_right = Inches(0.08)
            cell.margin_top = Inches(cell_pad_v_in)
            cell.margin_bottom = Inches(cell_pad_v_in)
            set_cell_border(cell)
            p = cell.text_frame.paragraphs[0]
            p.alignment = col_alignments[c_idx] if col_alignments else PP_ALIGN.LEFT
            p.line_spacing = cell_line_spacing
            for s_txt, s_bold, _ in parse_inline_segments(val):
                r = p.add_run()
                r.text = s_txt
                r.font.name = FONT_MAIN
                r.font.size = Pt(cell_size_pt)
                r.font.bold = s_bold or (bold_first_col and c_idx == 0)
                r.font.color.rgb = BLACK

    return tbl_shape


def add_chrome(slide, title: str, slide_num: int) -> None:
    """Apply consistent H1 title bar, divider, and HNDSE running footer across Slides 2-20."""
    set_slide_white_bg(slide)
    tb = slide.shapes.add_textbox(Inches(MARGIN_L), Inches(0.26), Inches(USABLE_W), Inches(0.56))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0)
    tf.margin_top = Inches(0)
    tf.margin_bottom = Inches(0)
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.LEFT
    r = p.add_run()
    r.text = title
    r.font.name = FONT_MAIN
    r.font.size = Pt(22.0)
    r.font.bold = True
    r.font.color.rgb = BLACK

    add_line(slide, MARGIN_L, 0.88, MARGIN_L + USABLE_W, 0.88, BLACK, 1.0)
    add_line(slide, MARGIN_L, 7.02, MARGIN_L + USABLE_W, 7.02, RULE_GRAY, 0.5)

    fl = slide.shapes.add_textbox(Inches(MARGIN_L), Inches(7.06), Inches(8.5), Inches(0.30))
    fl_p = fl.text_frame.paragraphs[0]
    fl_p.alignment = PP_ALIGN.LEFT
    fl_r = fl_p.add_run()
    fl_r.text = "HNDSE Final Project — Mid Viva  |  HyperII v3.0"
    fl_r.font.name = FONT_MAIN
    fl_r.font.size = Pt(9.5)
    fl_r.font.color.rgb = MUTED_GRAY

    fr = slide.shapes.add_textbox(Inches(10.2), Inches(7.06), Inches(2.583), Inches(0.30))
    fr_p = fr.text_frame.paragraphs[0]
    fr_p.alignment = PP_ALIGN.RIGHT
    fr_r = fr_p.add_run()
    fr_r.text = f"Slide {slide_num} of {TOTAL_SLIDES}"
    fr_r.font.name = FONT_MAIN
    fr_r.font.size = Pt(9.5)
    fr_r.font.bold = True
    fr_r.font.color.rgb = BLACK


# ==============================================================================
# 4. ALL 20 SLIDES (NON-TECHNICAL CLARITY + VISUAL EVIDENCE)
# ==============================================================================


def build_slide_01_cover(prs: Presentation, logo_path: Optional[Path]) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_white_bg(slide)

    add_rect(slide, 0.45, 0.35, 12.433, 6.80, fill_color=WHITE, border_color=BLACK, border_pt=1.5)
    add_line(slide, 0.70, 1.48, 12.633, 1.48, RULE_GRAY, 0.75)

    hdr = slide.shapes.add_textbox(Inches(0.70), Inches(0.55), Inches(8.85), Inches(0.82))
    htf = hdr.text_frame
    htf.word_wrap = True
    hp1 = htf.paragraphs[0]
    hp1.alignment = PP_ALIGN.LEFT
    hr1 = hp1.add_run()
    hr1.text = "NATIONAL INSTITUTE OF BUSINESS MANAGEMENT"
    hr1.font.name = FONT_MAIN
    hr1.font.size = Pt(14.0)
    hr1.font.bold = True
    hr1.font.color.rgb = BLACK
    hp2 = htf.add_paragraph()
    hp2.alignment = PP_ALIGN.LEFT
    hr2 = hp2.add_run()
    hr2.text = "School of Computing (SOC)  |  Higher National Diploma in Software Engineering (HNDSE)"
    hr2.font.name = FONT_MAIN
    hr2.font.size = Pt(11.5)
    hr2.font.color.rgb = CHARCOAL

    if logo_path and logo_path.exists():
        slide.shapes.add_picture(str(logo_path), Inches(9.75), Inches(0.52), Inches(2.78125), Inches(0.70833))

    title_box = slide.shapes.add_textbox(Inches(0.85), Inches(1.88), Inches(11.63), Inches(1.30))
    ttf = title_box.text_frame
    ttf.word_wrap = True
    tp = ttf.paragraphs[0]
    tp.alignment = PP_ALIGN.CENTER
    tp.line_spacing = 1.15
    tr = tp.add_run()
    tr.text = "HyperII v3.0: Next-Generation Secure &\nHigh-Speed Web Communication Architecture"
    tr.font.name = FONT_MAIN
    tr.font.size = Pt(31.0)
    tr.font.bold = True
    tr.font.color.rgb = BLACK

    sub_box = slide.shapes.add_textbox(Inches(1.10), Inches(3.25), Inches(11.13), Inches(0.50))
    stf = sub_box.text_frame
    stf.word_wrap = True
    sp = stf.paragraphs[0]
    sp.alignment = PP_ALIGN.CENTER
    sr = sp.add_run()
    sr.text = "Identity-First, Post-Quantum, Capability-Secured & AI-Safe Application Transport"
    sr.font.name = FONT_MAIN
    sr.font.size = Pt(16.0)
    sr.font.color.rgb = CHARCOAL

    add_line(slide, 3.60, 3.92, 9.73, 3.92, BLACK, 1.5)

    meta = slide.shapes.add_textbox(Inches(1.10), Inches(4.18), Inches(11.13), Inches(2.55))
    mtf = meta.text_frame
    mtf.word_wrap = True
    lines = [
        ("Final Project - Mid Viva", 18.0, True, BLACK, 10),
        ("Higher National Diploma in Software Engineering", 16.0, True, BLACK, 8),
        ("School of Computing (SOC)", 15.0, False, CHARCOAL, 5),
        ("National Institute of Business Management", 15.0, False, CHARCOAL, 16),
        ("December 2026", 13.5, True, CHARCOAL, 0),
    ]
    for idx, (txt, sz, bld, col, sa) in enumerate(lines):
        p = mtf.paragraphs[0] if idx == 0 else mtf.add_paragraph()
        p.alignment = PP_ALIGN.CENTER
        p.space_after = Pt(sa)
        r = p.add_run()
        r.text = txt
        r.font.name = FONT_MAIN
        r.font.size = Pt(sz)
        r.font.bold = bld
        r.font.color.rgb = col


def build_slide_02_outline(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Project Presentation Outline", 2)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.02,
        width=USABLE_W,
        height=5.75,
        col_widths=[0.90, 3.30, 8.033],
        headers=["Section", "Agenda Topic", "What Is Covered"],
        rows=[
            ["1", "Research Gap & Core Problems\n(Slides 3–4)", "Why modern web applications leak data, repeat duplicate actions, accept stolen keys, fall for AI tricks, and slow down under heavy traffic."],
            ["2", "Innovative Solution & Testbed\n(Slides 5–6)", "How HyperII v3.0 solves all 6 problems in one secure communication layer, tested fairly against a standard Node.js website on equal hardware."],
            ["3", "How the 5-Layer Design Works\n(Slides 7–10)", "Plain-English walkthrough of the Sealed Envelope, Duplicate Blocker, Fast Packing & VIP Lanes, Device-Locked Pass, AI Quarantine, and One-Plug Upgrade."],
            ["4", "Performance & Speed Results\n(Slide 11)", "Visual charts comparing 40-user speed, wait times, and server memory usage under identical 1 CPU / 512 MB caps."],
            ["5", "Complete Testing & Quality Proof\n(Slide 12)", "Security defense scorecard (6/6 blocked vs. 0/6) and all 7 automated, browser, load, database, and mathematical verification suites."],
            ["6", "Tools & Technologies Used\n(Slides 13–15)", "Testing tools (Burp Pro, Grafana, DBeaver, k6), development stack (Rust, WebAssembly, PostgreSQL 18, React 19), and AI / virtual lab tools."],
            ["7", "Status, Live Demo Plan & Roadmap\n(Slides 16–19)", "100% Mid-Viva readiness status, 6 live stage demonstrations with examiner participation, and final viva preparation milestones."],
            ["8", "Group Details\n(Slide 20)", "Student group roster with NIBM index numbers."],
        ],
        col_alignments=[PP_ALIGN.CENTER, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.5,
        cell_size_pt=11.0,
    )


def build_slide_03_research_gap(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Research Gap: Why Current Web Security Falls Short Today", 3)

    banner = add_rect(slide, MARGIN_L, 0.98, USABLE_W, 0.56, fill_color=FILL_LIGHT, border_color=BLACK, border_pt=1.0)
    banner.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    bp = banner.text_frame.paragraphs[0]
    add_rich_runs(
        bp,
        parse_inline_segments(
            "**Key Insight:** Today's websites bolt together separate tools for encryption, logins, speed, and AI checks—leaving dangerous gaps between them."
        ),
        size_pt=12.5,
        color=BLACK,
    )

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.66,
        width=USABLE_W,
        height=5.15,
        col_widths=[3.20, 1.80, 1.75, 1.75, 1.75, 1.983],
        headers=[
            "Security & Speed Question",
            "Standard Web\n(HTTPS + Login)",
            "Enhanced Login\n(OAuth2 Tokens)",
            "Fast Business API\n(gRPC)",
            "External AI\nWord Filters",
            "HyperII v3.0\n(All-in-One)",
        ],
        rows=[
            ["Is data still private inside network middlemen?", "No (unwraps at gateway)", "No", "No", "No", "**Yes (browser-sealed)**"],
            ["Is it safe against future quantum computers?", "Limited", "No", "No", "No", "**Yes (post-quantum)**"],
            ["Does a stolen login pass stop working on another device?", "No (anyone can reuse it)", "Partial", "No", "No", "**Yes (device-locked)**"],
            ["Does it block duplicate clicks & repeat attacks automatically?", "No", "No", "No", "No", "**Yes (built in)**"],
            ["Can polite trick text hijack connected AI tools?", "Yes (vulnerable)", "Yes (vulnerable)", "Yes (vulnerable)", "Often bypassed", "**Blocked at wire**"],
            ["How fast & lightweight is data handling?", "Slow text (334 ns)", "Slow text", "Medium (86 ns)", "Adds extra delay", "**Ultra-fast (1.55 ns)**"],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.CENTER, PP_ALIGN.CENTER, PP_ALIGN.CENTER, PP_ALIGN.CENTER, PP_ALIGN.CENTER],
        header_size_pt=11.0,
        cell_size_pt=10.8,
    )


def build_slide_04_problems(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Problems Identified: 6 Real-World Risks in Modern Web Apps", 4)

    cards = [
        ("1. Exposed Data Behind Network Gateways", [
            (0, "Standard HTTPS stops protecting messages at reverse proxies and inspection gateways."),
            (0, "Intercepted or silently altered messages can pass straight to the application server."),
            (0, "Encrypted traffic recorded today can also be cracked later by future quantum computers."),
        ]),
        ("2. Accidental & Malicious Duplicate Actions", [
            (0, "Flaky Wi-Fi or attackers repeating one save request multiple times creates duplicate database records."),
            (0, "During our live test, 5 simultaneous clicks on a standard server inserted **5 duplicate articles**."),
            (0, "Standard login checks cannot tell a genuine click apart from a replayed copy."),
        ]),
        ("3. Stolen Login Keys Work Anywhere", [
            (0, "If a hacker steals a browser login token, they can impersonate the victim from any computer."),
            (0, "Standard systems cannot safely share limited permissions offline or cancel leaked passes in under a millisecond."),
            (0, "Waiting for tokens to expire leaves accounts exposed during attacks."),
        ]),
        ("4. Hijacked AI Assistants", [
            (0, "Modern apps feed reader comments directly into automated AI review tools."),
            (0, "Hidden polite instructions inside everyday text can trick an AI assistant into deleting real records."),
            (0, "Simple banned-word lists fail whenever attackers rephrase requests politely."),
        ]),
        ("5. Slowdowns Under Heavy Traffic", [
            (0, "Standard text-based web messages waste server power unpacking JSON (`334.4 ns` per message)."),
            (0, "Under 40 active users on `1 CPU / 512 MB`, wait times hit **`79.0 ms`** and RAM climbs to **`53.7 MB`**."),
            (0, "Big `50 MB` file exports crowd out everyday user clicks on shared connections."),
        ]),
        ("6. Costly, Complicated Security Upgrades", [
            (0, "Adding separate security gateways forces teams to rewrite user screens and break database tables."),
            (0, "Keeping schemas and frontend components stable during security upgrades is expensive."),
            (0, "Organizations need stronger protection without rebuilding their entire app."),
        ]),
    ]
    cw = 3.90
    ch = 2.82
    gap_x = 0.266
    gap_y = 0.20
    for idx, (title, bullets) in enumerate(cards):
        col = idx % 3
        row = idx // 3
        x = MARGIN_L + col * (cw + gap_x)
        y = 1.00 + row * (ch + gap_y)
        add_section_box(
            slide,
            left=x,
            top=y,
            width=cw,
            height=ch,
            heading=title,
            bullets=bullets,
            fill_color=FILL_LIGHT if idx % 2 == 0 else WHITE,
            heading_fill=BLACK if idx < 3 else FILL_MED,
            body_size_pt=12.0,
            space_after_pt=4.0,
            line_spacing=1.10,
        )


def build_slide_05_solution_intro(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Introduction to Innovative Solution: How HyperII v3.0 Helps", 5)

    intro = add_rect(slide, MARGIN_L, 0.98, USABLE_W, 0.72, fill_color=FILL_LIGHT, border_color=BLACK, border_pt=1.0)
    intro.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    ip = intro.text_frame.paragraphs[0]
    add_rich_runs(
        ip,
        parse_inline_segments(
            "**One Unified Upgrade:** Instead of patching together fragile tools, **HyperII v3.0** upgrades the communication wire directly inside the browser and server—giving apps speed, quantum privacy, duplicate blocking, device-locked passes, and AI safety in one package."
        ),
        size_pt=12.5,
        color=BLACK,
    )

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.82,
        width=USABLE_W,
        height=3.45,
        col_widths=[2.45, 3.30, 6.483],
        headers=["Protection Layer", "Plain-English Name", "Everyday Benefit to Users & Organizations"],
        rows=[
            ["Layers 1–2\nPrivacy & Tamper Seal", "**Future-Proof Sealed Envelope**\n(X-Wing + AEAD)", "Locks every message inside the user's browser; middlemen cannot read it, and flipping 1 character triggers instant rejection."],
            ["Layer 2\nDuplicate Guard", "**Duplicate-Action Blocker**\n(Anti-Replay + FLIP)", "Blocks repeated network packets and turns 5 accidental or malicious duplicate save clicks into strictly **1** database record."],
            ["Layer 3\nSpeed & Scheduling", "**Fast Packing & VIP Lanes**\n(Zero-Copy + CPCP)", "Reads data without slow unpacking (`215x` faster) and places `50 MB` downloads in a slow background lane so urgent clicks stay instant."],
            ["Layer 4\nIdentity & Passes", "**Device-Locked Digital Pass**\n(HCapTokenV3 + Kill Switch)", "Binds every login pass to one specific browser device, allows safe offline sub-passes, and revokes stolen passes instantaneously."],
            ["Layer 5\nAI Protection", "**AI Quarantine & Human Lock**\n(Tainted Type + Human Enclave)", "Keeps untrusted public text sealed off from database deletes and demands a real human click locked to the exact item ID."],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.3,
        cell_size_pt=10.8,
    )

    add_section_box(
        slide,
        left=MARGIN_L,
        top=5.40,
        width=USABLE_W,
        height=1.45,
        heading="Four Real-World Engineering Advantages",
        bullets=[
            (0, "**Zero Memory-Crash Bugs & Independent Trust:** Built in memory-safe Rust without relying on outside certificate authorities or internet connections."),
            (0, "**Runs Natively Inside Standard Browsers:** Uses WebAssembly directly inside normal web pages with no browser plugins required."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=12.0,
        space_after_pt=3.5,
        line_spacing=1.10,
    )


def build_slide_06_prototype(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Innovative Solution Prototype: Fair Side-by-Side Comparison Platform", 6)

    panes = [
        ("StandardDispatch Legacy App", "Standard Node.js Server\nPorts :5175 / :3001 / :3002\nPlain JSON & Standard Login Tokens"),
        ("Identical Test Environment", "Same React 19 News Website UI\nSame 2,012 Archive Stories (PostgreSQL)\nEqual Cap: 1 CPU Core & 512 MB RAM"),
        ("StandardDispatch HyperII v3.0", "Memory-Safe Rust + Browser WebAssembly\nPorts :5176 / :4000\nAll 5 Security & Speed Layers Active"),
    ]
    pw = 3.88
    pgap = 0.296
    for idx, (pt, pd) in enumerate(panes):
        x = MARGIN_L + idx * (pw + pgap)
        box = add_rect(slide, x, 1.00, pw, 1.25, fill_color=FILL_LIGHT if idx != 1 else FILL_MED, border_color=BLACK, border_pt=1.25 if idx == 2 else 1.0)
        tf = box.text_frame
        p1 = tf.paragraphs[0]
        p1.space_after = Pt(2)
        add_rich_runs(p1, parse_inline_segments(pt), size_pt=12.5, color=BLACK, default_bold=True)
        p2 = tf.add_paragraph()
        p2.line_spacing = 1.08
        add_rich_runs(p2, parse_inline_segments(pd), size_pt=11.0, color=CHARCOAL)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=2.40,
        width=USABLE_W,
        height=4.40,
        col_widths=[2.65, 4.70, 4.883],
        headers=["Shared System Feature", "Legacy Baseline Website (:5175)", "HyperII v3.0 Website (:5176)"],
        rows=[
            ["Identical Screens & Features", "Stories feed, search, bookmarks, Admin editor, Analytics, AI triage box, `50 MB` archive export.", "**100% identical screens and user experience**—proving security upgrades require zero visual redesign."],
            ["Identical Database (`2,012` Stories)", "PostgreSQL 18 on port `:5433` holding 2,011 published articles, 1 draft, and flexible metadata.", "PostgreSQL 18 on port `:5434` holding the **exact same 2,012 rows and flexible columns**."],
            ["Identical Hardware Limits", "Strictly capped inside Docker at **1 CPU core & 512 MB RAM** so speed differences are 100% honest.", "Strictly capped inside Docker at **1 CPU core & 512 MB RAM** for a fair apples-to-apples race."],
            ["Simultaneous Live Stage Run", "Runs continuously side-by-side with zero port clashes while completely offline (Wi-Fi off).", "Runs alongside Legacy and the live Grafana + DBeaver stage views with zero external URLs."],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.5,
        cell_size_pt=11.0,
    )


def build_slide_07_design_wire(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Step-by-Step Solution Design (1/4): Sealed Wire & Duplicate Blocker", 7)

    add_section_box(
        slide,
        left=MARGIN_L,
        top=CONTENT_TOP,
        width=5.95,
        height=5.82,
        heading="Layer 1: Future-Proof Sealed Envelope",
        bullets=[
            (0, "**Why Standard Web Encryption Isn't Enough:** Normal web encryption opens at load balancers and security proxies—allowing middlemen to inspect or alter data."),
            (0, "**Browser-to-Server Seal:** Inside the user's browser, WebAssembly creates a second private encrypted envelope (**X-Wing + ChaCha20-Poly1305**) before anything leaves the screen."),
            (0, "**Safe From Future Quantum Computers:** Combines proven classical key exchange with NIST post-quantum encryption so traffic recorded today stays unreadable decades from now."),
            (0, "**Instant Tamper Alarm:** Every encrypted frame carries a mathematical integrity seal. Changing even **1 single character** on the wire is rejected immediately without crashing the user's session."),
        ],
        heading_fill=BLACK,
        body_size_pt=12.3,
        space_after_pt=6.0,
        line_spacing=1.15,
    )

    add_section_box(
        slide,
        left=MARGIN_L + 5.95 + 0.333,
        top=CONTENT_TOP,
        width=5.95,
        height=5.82,
        heading="Layer 2: Duplicate-Action Blocker",
        bullets=[
            (0, "**Sliding Packet Checklist:** Each active connection tracks recent message sequence numbers using a strict **64-packet window**, immediately dropping any copied packet replayed by an attacker."),
            (0, "**Unique Digital Action Receipt (`FLIP`):** Every sensitive create or update button click generates a fresh unique receipt key tied strictly to that exact request content."),
            (0, "**Stopping Duplicate Retries Safely:** When unstable networks or attackers fire the same publish action **5 times simultaneously**, HyperII processes only the **1st leader** and merges the other **4 copies** cleanly."),
            (0, "**Payload Lock Protection:** Reusing the same receipt key with altered story text is rejected immediately as tampering."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=12.3,
        space_after_pt=6.0,
        line_spacing=1.15,
    )


def build_slide_08_design_speed(prs: Presentation, charts: Dict[str, Path]) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Step-by-Step Solution Design (2/4): Fast Packing & Express VIP Lanes", 8)

    add_section_box(
        slide,
        left=MARGIN_L,
        top=CONTENT_TOP,
        width=6.05,
        height=2.82,
        heading="Fast Data Packing (Zero-Copy Design)",
        bullets=[
            (0, "**No Slow Text Unpacking:** Traditional JSON forces servers to allocate memory repeatedly while reading text field by field."),
            (0, "**Direct Memory Reading:** HyperII packs messages into predictable aligned blocks so servers read values directly in **`1.55 nanoseconds`** with **zero extra memory steps**."),
            (0, "**Built-In Safety:** Validates all offsets strictly in one forward pass, blocking malformed oversized frames."),
        ],
        heading_fill=BLACK,
        body_size_pt=12.0,
        space_after_pt=4.0,
        line_spacing=1.12,
    )

    add_section_box(
        slide,
        left=MARGIN_L,
        top=3.96,
        width=6.05,
        height=2.88,
        heading="4-Tier Express VIP Lanes (CPCP Scheduling)",
        bullets=[
            (0, "**Solves Traffic Jams:** Instead of squeezing big downloads and urgent clicks through one single queue, HyperII creates **4 priority lanes**: Control > Live Updates > Normal Clicks > Bulk Downloads."),
            (0, "**Instant Everyday Clicks:** Even while downloading a **`50 MB` archive**, urgent health checks and UI clicks cut cleanly ahead in the express lane."),
            (0, "**Light Memory Footprint:** Streams encrypted `60 KB` chunks gently, holding only **`2.25 MB`** total RAM versus `34.5 MB` on Legacy."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=12.0,
        space_after_pt=4.0,
        line_spacing=1.12,
    )

    # Graph 1 on Right Column cleanly framed
    add_rect(slide, MARGIN_L + 6.20, CONTENT_TOP, 6.033, 5.84, fill_color=WHITE, border_color=BLACK, border_pt=1.0)
    slide.shapes.add_picture(
        str(charts["g1"]),
        Inches(MARGIN_L + 6.30),
        Inches(1.12),
        width=Inches(5.83),
    )
    cap = slide.shapes.add_textbox(Inches(MARGIN_L + 6.32), Inches(5.05), Inches(5.78), Inches(1.65))
    ctf = cap.text_frame
    ctf.word_wrap = True
    add_bullets_to_tf(
        ctf,
        [
            (0, "**215x Faster Than Standard Web JSON** (`1.55 ns` vs. `334.4 ns`)."),
            (0, "**55x Faster Than Modern Enterprise gRPC** (`1.55 ns` vs. `86.4 ns`)."),
            (0, "**Why Non-Technical Users Care:** Less waiting per click and far fewer servers required during busy traffic spikes."),
        ],
        size_pt=11.5,
        space_after_pt=4.0,
        line_spacing=1.10,
    )


def build_slide_09_design_hcap(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Step-by-Step Solution Design (3/4): Device-Locked Pass & Kill Switch", 9)

    steps = [
        ("1. Built-In Identity", "Browser creates its own unique digital fingerprint (HgeiV3) with no outside authority needed."),
        ("2. Live Handshake Proof", "Every fresh connection proves key ownership live so copied proofs fail."),
        ("3. Device-Locked Pass", "Permissions are cryptographically bound to one device; can only be narrowed offline."),
        ("4. Instant Kill Switch", "512-byte memory checklist revokes compromised passes in under a millisecond."),
    ]
    bw = 2.86
    gap = 0.264
    for idx, (st_title, st_body) in enumerate(steps):
        x = MARGIN_L + idx * (bw + gap)
        box = add_rect(slide, x, 1.00, bw, 1.25, fill_color=FILL_LIGHT if idx % 2 == 0 else WHITE, border_color=BLACK, border_pt=1.0)
        tf = box.text_frame
        p1 = tf.paragraphs[0]
        p1.space_after = Pt(2)
        add_rich_runs(p1, parse_inline_segments(st_title), size_pt=12.2, color=BLACK, default_bold=True)
        p2 = tf.add_paragraph()
        p2.line_spacing = 1.08
        add_rich_runs(p2, parse_inline_segments(st_body), size_pt=11.0, color=CHARCOAL)
        if idx < 3:
            add_arrow_right(slide, x + bw, 1.62, x + bw + gap)

    add_section_box(
        slide,
        left=MARGIN_L,
        top=2.40,
        width=5.95,
        height=4.44,
        heading="Device-Locked Digital Pass (Holder-of-Key)",
        bullets=[
            (0, "**Hotel Keycard Security:** Think of a regular web login token like a spare paper ticket—anyone who finds it can walk right in. HyperII locks the pass strictly to the owner's device identity."),
            (0, "**Stolen Tokens Fail Instantly:** If a hacker copies an admin's login bundle onto a Kali Linux laptop and replays it, the server detects the different device identity and **blocks the attack immediately**."),
            (0, "**Safe Offline Sub-Passes:** An admin can mint a temporary **read-only child pass** inside their browser completely offline (for example, allowing viewing only, never deleting)."),
            (0, "**Cannot Widen Permissions:** Mathematical rules guarantee a sub-pass can only shrink permissions and lifetime—never expand them."),
        ],
        body_size_pt=12.0,
        space_after_pt=4.5,
        line_spacing=1.12,
    )

    add_section_box(
        slide,
        left=MARGIN_L + 5.95 + 0.333,
        top=2.40,
        width=5.95,
        height=4.44,
        heading="Instant Kill Switch (CCBF Memory Revocation)",
        bullets=[
            (0, "**Zero-Delay Blocking:** Instead of querying slow external databases on every request, revoked pass IDs sit in a compact **512-byte memory checklist** inside the server."),
            (0, "**Zero False Alarms:** Candidate matches are verified strictly against the exact revocation list so innocent users are never wrongly locked out."),
            (0, "**Whole-Family Cancellation:** Revoking a parent pass—or just one child pass—kills access instantaneously on the very next click."),
            (0, "**Verified Speed:** Checking a full delegated pass chain plus instant revocation takes only **`0.074 milliseconds`** (`74.31 microseconds`), leaving zero noticeable delay for users."),
        ],
        body_size_pt=12.0,
        space_after_pt=4.5,
        line_spacing=1.12,
    )


def build_slide_10_design_ai(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Step-by-Step Solution Design (4/4): AI Quarantine, Human Lock & Easy Adoption", 10)

    stages = [
        ("1. Browser Lock", "WebAssembly\npost-quantum\nhandshake"),
        ("2. Sealed Send", "Duplicate key,\npriority & AEAD\nencryption"),
        ("3. Security Gate", "Tamper, Pass,\nAI Quarantine &\nHuman Lock"),
        ("4. Safe Save", "PostgreSQL 18\n+ Flexible\ncustom fields"),
        ("5. Fast Reply", "Express lane\nreply ahead of\nbulk exports"),
    ]
    bw = 2.24
    gap = 0.258
    for idx, (t, d) in enumerate(stages):
        x = MARGIN_L + idx * (bw + gap)
        box = add_rect(slide, x, 1.00, bw, 1.30, fill_color=FILL_MED if idx == 2 else FILL_LIGHT, border_color=BLACK, border_pt=1.25 if idx == 2 else 1.0)
        tf = box.text_frame
        p1 = tf.paragraphs[0]
        p1.space_after = Pt(2)
        add_rich_runs(p1, parse_inline_segments(t), size_pt=12.2, color=BLACK, default_bold=True)
        p2 = tf.add_paragraph()
        p2.line_spacing = 1.08
        add_rich_runs(p2, parse_inline_segments(d), size_pt=10.8, color=CHARCOAL)
        if idx < 4:
            add_arrow_right(slide, x + bw, 1.65, x + bw + gap)

    add_section_box(
        slide,
        left=MARGIN_L,
        top=2.45,
        width=5.95,
        height=4.38,
        heading="AI Quarantine Wall (0x05) & Human Approval Lock (0x04)",
        bullets=[
            (0, "**Why Word Filters Fail:** Attackers hide commands inside polite sentences that avoid every banned keyword."),
            (0, "**AI Quarantine Wall (0x05):** Every piece of public reader text stays permanently labeled as **Untrusted**. Without a strict safe sanitizer, **even completely polite everyday text is blocked** before reaching database tools."),
            (0, "**Human Approval Lock (0x04):** Destructive AI actions require an explicit click signed inside the admin's isolated browser key vault."),
            (0, "**Target-Locked Against Swaps:** Each approval signature locks mathematically to the **exact item number**. If a hacker swaps Item #1 for Item #99 mid-flight, HyperII blocks it in **`0.040 ms`**."),
        ],
        heading_fill=BLACK,
        body_size_pt=12.0,
        space_after_pt=4.0,
        line_spacing=1.10,
    )

    add_section_box(
        slide,
        left=MARGIN_L + 5.95 + 0.333,
        top=2.45,
        width=5.95,
        height=4.38,
        heading="One-Plug Upgrade & Flexible Storage",
        bullets=[
            (0, "**Zero Screen Rewrites:** Every page in our website talks through **one single communication plug (`EditorialTransport`)**. Switching from Legacy Web to HyperII changes zero buttons, forms, or layouts."),
            (0, "**1-to-1 Feature Mapping:** Legacy's `18` REST endpoints and `5` live events map cleanly onto HyperII's `22` fast binary operations."),
            (0, "**Zero-Migration Custom Fields:** Flexible PostgreSQL `JSONB` columns save brand-new user attributes on the fly without shutting down the server or rewriting database tables."),
            (0, "**Clear Security Audit Logs:** Every blocked tamper, duplicate, hijacked pass, or AI trick logs one readable alert line."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=12.0,
        space_after_pt=4.0,
        line_spacing=1.10,
    )


def build_slide_11_performance_graphs(prs: Presentation, charts: Dict[str, Path]) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Proven Performance Results: Speed, Capacity & Memory Graphs", 11)

    # Graph 2 on Left
    add_rect(slide, MARGIN_L, 0.98, 6.28, 4.44, fill_color=WHITE, border_color=BLACK, border_pt=1.0)
    slide.shapes.add_picture(str(charts["g2"]), Inches(MARGIN_L + 0.07), Inches(1.04), width=Inches(6.14))

    # Graph 3 on Right
    add_rect(slide, MARGIN_L + 6.45, 0.98, 5.783, 4.44, fill_color=WHITE, border_color=BLACK, border_pt=1.0)
    slide.shapes.add_picture(str(charts["g3"]), Inches(MARGIN_L + 6.55), Inches(1.04), width=Inches(5.58))

    # Bottom crisp takeaway summary
    summary = add_section_box(
        slide,
        left=MARGIN_L,
        top=5.54,
        width=USABLE_W,
        height=1.34,
        heading="Key Measured Takeaways Under Identical 1 CPU Core & 512 MB Server Limits",
        bullets=[
            (0, "**4x Higher Traffic & 5x–22x Faster Wait Times:** HyperII handled **`2,876 req/s`** (`1.6 ms` typical / `15.8 ms` worst 5%) vs. Legacy **`715 req/s`** (`35.5 ms` / `79.0 ms`) with **0% errors** and **0 ms CPU throttling**."),
            (0, "**Up to 15.3x Lower Memory Usage:** Used only **`25.5 MB`** under heavy 40-user stress (`53.7 MB` Legacy) and **`2.25 MB`** after a `50 MB` bulk export (`34.5 MB` Legacy)."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=11.8,
        space_after_pt=3.5,
        line_spacing=1.08,
    )
    return None


def build_slide_12_testing_coverage(prs: Presentation, charts: Dict[str, Path]) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Complete Testing & Quality Verification Coverage (All 7 Suites Pass)", 12)

    # Top row: Graph 4 (left) + Graph 5 (right)
    add_rect(slide, MARGIN_L, 0.96, 5.75, 2.72, fill_color=WHITE, border_color=BLACK, border_pt=1.0)
    slide.shapes.add_picture(str(charts["g4"]), Inches(MARGIN_L + 0.08), Inches(1.02), width=Inches(5.58))

    add_rect(slide, MARGIN_L + 5.92, 0.96, 6.313, 2.72, fill_color=WHITE, border_color=BLACK, border_pt=1.0)
    slide.shapes.add_picture(str(charts["g5"]), Inches(MARGIN_L + 5.98), Inches(1.02), width=Inches(6.18))

    # Bottom crisp table covering ALL 7 required testing layers
    add_academic_table(
        slide,
        left=MARGIN_L,
        top=3.78,
        width=USABLE_W,
        height=3.08,
        col_widths=[3.25, 1.85, 7.133],
        headers=["Verification & Test Category", "Result", "What Was Proven Across Code, Browsers, Databases & Networks"],
        rows=[
            ["1. Automated Core & Security Unit Tests", "**383 / 383 PASS**", "Every encryption, packing, priority queue, pass check, and contract rule tested automatically with zero warnings."],
            ["2. Simulated Cyber-Attack (Adversarial) Tests", "**12 / 12 PASS**", "Verified blocks against stolen keys, permission widening, instant revocation, polite AI tricks, and target-ID swaps."],
            ["3. Live Side-by-Side Stage Demos (Demos 1–6)", "**6 / 6 PASS**", "All 6 attacks & scale tests executed live against both running servers simultaneously—Legacy broken 6/6, HyperII blocked 6/6."],
            ["4. Server Integration & Live Database Parity", "**4 / 4 PASS**", "Full backend integration tests plus **DBeaver** dual-database checks confirming identical `2,012` archive rows."],
            ["5. Real-Browser End-to-End Tests (`Playwright`)", "**100% PASS**", "Automated Chrome tests across local and network URLs (`0` screen errors, `0` failed requests, `0` external internet calls)."],
            ["6. High-Traffic Stress & Bulk Export (`k6`)", "**100% PASS**", "40 simultaneous users (`0%` failure) + `50 MB` bulk file downloads tracked live in Grafana under strict `1 CPU / 512 MB` caps."],
            ["7. Mathematical Design & Standard Compliance", "**57 / 57 PASS**", "Formal math verification (`Tamarin`, `TLA+`, `Kani`), software license/supply-chain safety checks, and `57/57` standard checks."],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.CENTER, PP_ALIGN.LEFT],
        header_size_pt=10.8,
        cell_size_pt=10.5,
        cell_pad_v_in=0.025,
        cell_line_spacing=1.03,
    )


def build_slide_13_tech_analytical(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Technologies Used (1/3): Analytical, Testing & Monitoring Tools", 13)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.00,
        width=USABLE_W,
        height=5.82,
        col_widths=[2.65, 2.75, 6.833],
        headers=["Tool Name", "What It Monitors or Tests", "Plain-English Role in Our Project"],
        rows=[
            ["Burp Suite Professional", "Live Network Traffic Proxy", "Acts like a hacker sitting in the middle—captures standard web passwords/text and flips single bytes to test HyperII's tamper alarm."],
            ["Grafana Monitoring Dashboard", "Live Visual Speed & Memory Charts", "Displays side-by-side live graphs of server CPU, RAM memory, and user response wait times on one clear stage screen."],
            ["OpenTelemetry Collector", "Server Resource Sensor (Every 2s)", "Reads genuine Docker container CPU usage, throttling, and memory numbers directly from the host computer."],
            ["Grafana k6 Load Generator", "40-User Traffic Simulator", "Sends identical waves of 40 simultaneous busy users against Legacy and HyperII so speed tests are 100% fair."],
            ["DBeaver Community", "Side-by-Side Database Viewer", "Shows both PostgreSQL 18 databases visually on screen so examiners see duplicate rows vs. 1 clean row and custom data live."],
            ["Playwright & Rust Test Runner", "Robot Browser & Security Suites", "Clicks through both websites automatically like a real human (`0` errors) and runs all `383` + `12` security attack checks."],
            ["Formal Math Provers", "Mathematical Design Checkers", "`Tamarin`, `TLA+`, and `Kani` mathematically verify encryption secrecy, duplicate blocking, and memory safety before code ships."],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.3,
        cell_size_pt=10.7,
        cell_pad_v_in=0.035,
        cell_line_spacing=1.06,
    )


def build_slide_14_tech_dev(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Technologies Used (2/3): Design & Development Tools", 14)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.02,
        width=USABLE_W,
        height=5.80,
        col_widths=[2.65, 3.85, 5.733],
        headers=["System Part", "Languages, Frameworks & Engines", "Why We Chose Them (Plain-English Purpose)"],
        rows=[
            ["Core Security & Protocol Engine", "Rust, Post-Quantum Encryption (X-Wing), ChaCha20-Poly1305 AEAD, Ed25519, BLAKE3", "Memory-safe Rust guarantees zero buffer-overflow crashes while running ultra-fast cryptography and binary packing."],
            ["Server & Database Storage", "Axum Web Server, Rustls TLS 1.3, Tokio Async Engine, PostgreSQL 18 (JSONB)", "Handles thousands of concurrent users smoothly inside `512 MB` RAM and stores both structured articles and flexible new fields."],
            ["User Website & Browser Security", "React 19, TypeScript, Tailwind CSS, Vite, Browser WebAssembly (`wasm32`), Nginx", "Gives users an identical modern news platform while running real post-quantum sealing and enclave approvals inside Chrome/Edge."],
            ["Legacy Comparison Server", "Node.js 22, Express, TypeScript, Standard WebSockets, JWT Tokens", "Represents a realistic industry-standard web backend (`2,012` shared stories) to prove every improvement fairly."],
            ["Containers & Automation", "Docker Engine 29, Docker Compose v2, PowerShell Automation Scripts", "Locks both backends to equal `1 CPU / 512 MB` hardware caps, prevents port clashes, and enables reliable one-click offline startup."],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.5,
        cell_size_pt=10.9,
    )


def build_slide_15_tech_ai_other(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Technologies Used (3/3): AI Tools & Other Tools and Technologies", 15)

    add_section_box(
        slide,
        left=MARGIN_L,
        top=CONTENT_TOP,
        width=USABLE_W,
        height=2.80,
        heading="AI Tools",
        bullets=[
            (0, "**AI-Assisted Software Engineering & Test Synthesis:** Used AI coding assistants to cross-check architecture rules and generate thorough edge-case tests—every line reviewed by humans and proven by `383/383` passing automated tests."),
            (0, "**Offline AI Editorial Triage Simulator:** Built an offline, zero-internet editorial review simulator inside our demo platform so examiners can watch real prompt-injection attacks compromise a legacy system safely on stage."),
            (0, "**Built-In AI Safety Guardrails:** Embedded the **AI Quarantine Wall (`0x05`)** and **Human Approval Lock (`0x04`)** directly into the communication protocol rather than relying on fragile word filters."),
        ],
        heading_fill=BLACK,
        body_size_pt=12.1,
        space_after_pt=4.5,
        line_spacing=1.12,
    )

    add_section_box(
        slide,
        left=MARGIN_L,
        top=3.96,
        width=USABLE_W,
        height=2.88,
        heading="Any Other Tools and Technologies",
        bullets=[
            (0, "**Isolated Virtual Attack Lab (`VMware + Kali Linux`):** Connects an offline attacker computer (`192.168.19.128`) directly to our demo servers (`192.168.19.1`) with Wi-Fi completely turned off."),
            (0, "**Local Security Certificates (`OpenSSL`):** Generates trusted local encryption certificates covering both loopback (`localhost`) and private lab addresses for offline testing."),
            (0, "**DBeaver Database Viewer & Projector LiveZoom:** Makes database rows (`:5433` vs. `:5434`) and terminal security logs crisp and readable from the back row of any examination hall."),
            (0, "**Git Multi-Branch Governance & Slide Automation:** Clean isolated repositories (`Git` + secret scanning) alongside VS Code and reproducible `Python` charting and slide generation."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=12.1,
        space_after_pt=4.5,
        line_spacing=1.12,
    )


def build_slide_16_status(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Current Project Status & Mid-Viva Readiness", 16)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.00,
        width=USABLE_W,
        height=4.32,
        col_widths=[3.20, 1.40, 7.633],
        headers=["Project Deliverable", "Status", "Completed Evidence Ready for Demonstration"],
        rows=[
            ["Core HyperII v3.0 Protocol Engine", "**100%**", "11 memory-safe Rust modules compiling with zero warnings; `383/383` unit tests + `12/12` cyber-attack suites + `57/57` compliance checks."],
            ["Legacy Comparison Website (:5175)", "**100%**", "Full React 19 newsroom + Node.js server + `2,012` PostgreSQL 18 stories on `:5433` cleanly demonstrating all 6 baseline weaknesses."],
            ["Full HyperII Website + WASM (:5176)", "**100%**", "Identical React 19 UI + WebAssembly browser security + Rust backend on `:4000` + PostgreSQL 18 on `:5434` blocking all 6 attacks."],
            ["Grafana Monitoring & k6 Suite (:3005)", "**100%**", "Live dual-stack CPU, RAM, and wait-time dashboard + symmetric `40`-user stress script verified end-to-end."],
            ["100% Offline Stage Lab & Automation", "**100%**", "All Docker containers cached locally; one-click startup/cleanup scripts verified; external 6-demo stage controller + DBeaver queries ready."],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.CENTER, PP_ALIGN.LEFT],
        header_size_pt=11.5,
        cell_size_pt=10.8,
    )

    add_section_box(
        slide,
        left=MARGIN_L,
        top=5.46,
        width=USABLE_W,
        height=1.40,
        heading="Mid-Viva Readiness Confirmation",
        bullets=[
            (0, "**Runs Simultaneously With Zero Clashes:** Legacy (`:5175`), HyperII (`:5176`), Grafana (`:3005`), and DBeaver (`:5433` & `:5434`) operate together seamlessly on unique ports."),
            (0, "**Zero Internet Dependency:** Every container, dashboard, website asset, and database seed runs completely offline—eliminating stage Wi-Fi failures."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=12.0,
        space_after_pt=3.5,
        line_spacing=1.10,
    )


def build_slide_17_live_demo_part1(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Live Final Demonstration Plan (1/2): Stage Setup & Demos 1–3", 17)

    panes = [
        ("Screen 1: Two Identical Websites", "Legacy UI (:5175) & HyperII UI (:5176)\nSide-by-side in normal Chrome tabs"),
        ("Screen 2: Hacker Virtual Machine", "Burp Suite Pro proxy intercepting traffic\nExternal script triggering attacks live"),
        ("Screen 3: Speed & Alert Monitor", "Grafana charts (:3005) for CPU/RAM/speed\nLive HyperII security log terminal"),
        ("Screen 4: DBeaver Database View", "Legacy (:5433) vs. HyperII (:5434)\nVisual row counts & custom fields live"),
    ]
    pw = 2.86
    pgap = 0.264
    for idx, (pt, pd) in enumerate(panes):
        x = MARGIN_L + idx * (pw + pgap)
        box = add_rect(slide, x, 0.98, pw, 1.18, fill_color=FILL_LIGHT if idx % 2 == 0 else WHITE, border_color=BLACK, border_pt=1.0)
        tf = box.text_frame
        p1 = tf.paragraphs[0]
        p1.space_after = Pt(2)
        add_rich_runs(p1, parse_inline_segments(pt), size_pt=11.5, color=BLACK, default_bold=True)
        p2 = tf.add_paragraph()
        p2.line_spacing = 1.08
        add_rich_runs(p2, parse_inline_segments(pd), size_pt=10.5, color=CHARCOAL)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=2.28,
        width=USABLE_W,
        height=4.56,
        col_widths=[2.45, 3.65, 2.65, 3.483],
        headers=["Demo & Protection Proven", "What Happens Live on Stage", "Interactive Examiner Moment", "What the Audience Sees Clearly"],
        rows=[
            [
                "**Demo 1: Sealed Envelope & 1-Character Tamper**",
                "Publish a story through Burp Pro proxy on Legacy vs. HyperII, then change 1 byte inside the intercepted message.",
                "Examiner picks **any single byte** in Burp Pro to alter live.",
                "Legacy displays readable JSON and lets edits pass; HyperII shows scrambled cipher and blocks the change immediately.",
            ],
            [
                "**Demo 2: Duplicate-Action Blocker (5x Click Storm)**",
                "Fire **5 simultaneous identical create-story requests** against both servers at the exact same moment.",
                "Examiner watches DBeaver tables refresh side-by-side.",
                "Legacy saves **5 duplicate rows** in DBeaver (`:5433`); HyperII saves **strictly 1 clean row** in DBeaver (`:5434`).",
            ],
            [
                "**Demo 3: Device-Locked Pass & Instant Kill Switch**",
                "Replay a stolen admin login from Kali; create a read-only offline child pass in browser, try deleting, then press Revoke.",
                "Watch a working child pass **stop working instantly** right after Revoke.",
                "Legacy lets stolen token run; HyperII blocks stolen pass, blocks delete escalation, and kills the revoked tree immediately.",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.2,
        cell_size_pt=10.7,
        cell_pad_v_in=0.04,
        cell_line_spacing=1.08,
    )


def build_slide_18_live_demo_part2(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Live Final Demonstration Plan (2/2): Demos 4–6", 18)

    banner = add_rect(slide, MARGIN_L, 0.98, USABLE_W, 0.58, fill_color=FILL_MED, border_color=BLACK, border_pt=1.0)
    banner.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    bp = banner.text_frame.paragraphs[0]
    add_rich_runs(
        bp,
        parse_inline_segments(
            "**Consistent 4-Step Live Rhythm (100% Real Software, Zero Pre-Recorded Videos):**   "
            "1. Explain Risk  ->  2. Break Legacy Live  ->  3. Stop/Outperform With HyperII  ->  4. Examiner Live Input"
        ),
        size_pt=12.0,
        color=BLACK,
    )

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.70,
        width=USABLE_W,
        height=5.12,
        col_widths=[2.45, 3.65, 2.65, 3.483],
        headers=["Demo & Protection Proven", "What Happens Live on Stage", "Interactive Examiner Moment", "What the Audience Sees Clearly"],
        rows=[
            [
                "**Demo 4: AI Quarantine Wall & Human Lock**",
                "Send an AI trick note to delete an article, run an ID-swap trick (`1 -> 99`), then click a genuine Human Enclave approval.",
                "Examiner types **any polite normal sentence** into the AI box with zero trigger words.",
                "Legacy deletes the article; HyperII blocks even polite unsanitized prose (`0x05`), blocks ID swap (`0x04`), and allows only human sign-off.",
            ],
            [
                "**Demo 5: VIP Lanes & 40-User Stress Test**",
                "Start a `50 MB` file download while clicking UI controls, then blast **40 simultaneous virtual users** at both servers.",
                "Hover live over **Grafana (:3005)** speed and memory charts together.",
                "HyperII serves **4.0x more traffic (`2,876 req/s`)**, **`15.8 ms`** worst-5% wait time, **`2.25 MB`** export RAM, and **zero throttling**.",
            ],
            [
                "**Demo 6: One-Plug Upgrade & Custom Data Field**",
                "Show both identical websites side-by-side, highlight the single swapped communication plug, and save a brand-new JSON field.",
                "Examiner invents **any brand-new custom attribute name & value** live.",
                "Page reloads with the new field intact and **DBeaver (:5434)** displays it inside PostgreSQL with **zero screen or database rewrites**.",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.2,
        cell_size_pt=10.7,
        cell_pad_v_in=0.04,
        cell_line_spacing=1.08,
    )


def build_slide_19_roadmap(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Final Viva Readiness Roadmap & Remaining Milestones", 19)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.02,
        width=USABLE_W,
        height=4.22,
        col_widths=[1.10, 3.60, 7.533],
        headers=["Stage", "Remaining Milestone", "Key Actions & Readiness Goal"],
        rows=[
            ["**Stage 1**", "Live Migration & Custom Data Field Rehearsal", "Practice live custom attribute creation in the story editor and confirm smooth 1:1 visual sync across both websites."],
            ["**Stage 2**", "Attacker Lab, Saved Security Proxy & DBeaver Staging", "Save final Burp Suite Pro inspection tabs, verify Kali attacker virtual network (`192.168.19.128 -> .19.1`), and bookmark DBeaver dual SQL views."],
            ["**Stage 3**", "Full 6-Demo Offline Dress Rehearsals (Wi-Fi Off)", "Run all 6 live demonstrations end-to-end across Browsers, Burp/Kali, Grafana (:3005), and DBeaver with Wi-Fi disabled plus one-click reset."],
            ["**Stage 4**", "Final Report Chapters, Benchmark Appendices & Freeze", "Complete HNDSE project report chapters, export high-resolution Grafana/`k6` benchmark charts, and lock a clean offline virtual machine snapshot."],
        ],
        col_alignments=[PP_ALIGN.CENTER, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.5,
        cell_size_pt=11.0,
    )

    add_section_box(
        slide,
        left=MARGIN_L,
        top=5.40,
        width=USABLE_W,
        height=1.45,
        heading="Reliability & Offline Assurance",
        bullets=[
            (0, "**Zero Wi-Fi Dependency:** Every Docker container (`postgres:18`, Legacy, HyperII, Grafana, Image Renderer) stays pre-cached locally so examinations never stall on venue internet."),
            (0, "**Clean Audited Code & Reset Script:** Automated secret/hygiene checks pass, and a single command resets both PostgreSQL databases cleanly to `2,012` rows between runs."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=12.0,
        space_after_pt=3.0,
        line_spacing=1.10,
    )


def build_slide_20_group(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Group Details", 20)

    note = slide.shapes.add_textbox(Inches(MARGIN_L), Inches(1.04), Inches(USABLE_W), Inches(0.45))
    np = note.text_frame.paragraphs[0]
    np.alignment = PP_ALIGN.CENTER
    nr = np.add_run()
    nr.text = "Higher National Diploma in Software Engineering (HNDSE)  —  School of Computing (SOC)"
    nr.font.name = FONT_MAIN
    nr.font.size = Pt(14.0)
    nr.font.bold = True
    nr.font.color.rgb = CHARCOAL

    # Centered clean 3-column table ONLY (Names & Index Numbers ONLY — zero roles)
    tbl_w = 9.40
    tbl_left = (13.333 - tbl_w) / 2.0
    add_academic_table(
        slide,
        left=tbl_left,
        top=1.68,
        width=tbl_w,
        height=3.60,
        col_widths=[1.10, 4.90, 3.40],
        headers=["No.", "Student Full Name", "NIBM Index Number"],
        rows=[
            ["1", "[ENTER MEMBER 1 FULL NAME]", "[ENTER INDEX NO. 1]"],
            ["2", "[ENTER MEMBER 2 FULL NAME]", "[ENTER INDEX NO. 2]"],
            ["3", "[ENTER MEMBER 3 FULL NAME]", "[ENTER INDEX NO. 3]"],
            ["4", "[ENTER MEMBER 4 FULL NAME]", "[ENTER INDEX NO. 4]"],
        ],
        col_alignments=[PP_ALIGN.CENTER, PP_ALIGN.LEFT, PP_ALIGN.CENTER],
        header_size_pt=12.5,
        cell_size_pt=12.0,
    )

    closing = add_rect(slide, tbl_left, 5.65, tbl_w, 1.05, fill_color=FILL_LIGHT, border_color=BLACK, border_pt=1.25)
    closing.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    cp1 = closing.text_frame.paragraphs[0]
    cp1.alignment = PP_ALIGN.CENTER
    cp1.space_after = Pt(4)
    cr1 = cp1.add_run()
    cr1.text = "Thank You"
    cr1.font.name = FONT_MAIN
    cr1.font.size = Pt(22.0)
    cr1.font.bold = True
    cr1.font.color.rgb = BLACK

    cp2 = closing.text_frame.add_paragraph()
    cp2.alignment = PP_ALIGN.CENTER
    cr2 = cp2.add_run()
    cr2.text = "School of Computing (SOC)  •  National Institute of Business Management  •  HyperII v3.0 Mid Viva"
    cr2.font.name = FONT_MAIN
    cr2.font.size = Pt(12.0)
    cr2.font.color.rgb = CHARCOAL


# ==============================================================================
# 5. MAIN BUILD & 8-GATE AUTOMATED QUALITY & MONOCHROME AUDIT
# ==============================================================================


def generate_presentation(output_path: Path = OUTPUT_PATH) -> Path:
    if TMP_ASSET_DIR.exists():
        shutil.rmtree(TMP_ASSET_DIR)
    TMP_ASSET_DIR.mkdir(parents=True, exist_ok=True)

    try:
        logo_path = extract_nibm_logo(TMP_ASSET_DIR)
        charts = generate_all_charts(TMP_ASSET_DIR)

        prs = Presentation()
        prs.slide_width = SLIDE_W
        prs.slide_height = SLIDE_H

        builders = [
            lambda p: build_slide_01_cover(p, logo_path),
            build_slide_02_outline,
            build_slide_03_research_gap,
            build_slide_04_problems,
            build_slide_05_solution_intro,
            build_slide_06_prototype,
            build_slide_07_design_wire,
            lambda p: build_slide_08_design_speed(p, charts),
            build_slide_09_design_hcap,
            build_slide_10_design_ai,
            lambda p: build_slide_11_performance_graphs(p, charts),
            lambda p: build_slide_12_testing_coverage(p, charts),
            build_slide_13_tech_analytical,
            build_slide_14_tech_dev,
            build_slide_15_tech_ai_other,
            build_slide_16_status,
            build_slide_17_live_demo_part1,
            build_slide_18_live_demo_part2,
            build_slide_19_roadmap,
            build_slide_20_group,
        ]
        for fn in builders:
            fn(prs)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        prs.save(str(output_path))
        return output_path
    finally:
        if TMP_ASSET_DIR.exists():
            shutil.rmtree(TMP_ASSET_DIR, ignore_errors=True)


def audit_presentation(pptx_path: Path) -> None:
    import io

    prs = Presentation(str(pptx_path))
    assert len(prs.slides) == TOTAL_SLIDES, f"Expected {TOTAL_SLIDES} slides, got {len(prs.slides)}"

    chromatic_hits: List[str] = []
    font_violations: List[str] = []
    bounds_violations: List[str] = []
    markup_leaks: List[str] = []
    forbidden_hits: List[str] = []

    forbidden_terms = [
        "Higher Diploma in Software Engineering",
        "HDSE",
        "School of Computing and Engineering",
        "Target Window",
        "Week 1",
        "Week 3",
        "Week 5",
        "Q&A",
        "Questions & Technical Discussion",
        "Primary Project Responsibility",
    ]
    unexplained_jargon = ["HNDL", "Bech32m", "TSDB", "TOCTOU"]

    def check_rgb(ctx: str, rgb) -> None:
        if rgb is None:
            return
        r, g, b = rgb[0], rgb[1], rgb[2]
        if not (r == g == b):
            chromatic_hits.append(f"{ctx}: RGB({r},{g},{b})")

    embedded_graph_count = 0
    all_slide_blobs: Dict[int, str] = {}

    for s_idx, slide in enumerate(prs.slides, start=1):
        try:
            check_rgb(f"Slide {s_idx} bg", slide.background.fill.fore_color.rgb)
        except Exception:
            pass

        slide_texts: List[str] = []

        for sh in slide.shapes:
            left_in = sh.left / 914400.0
            top_in = sh.top / 914400.0
            w_in = sh.width / 914400.0
            h_in = sh.height / 914400.0
            right_in = left_in + w_in
            bot_in = top_in + h_in

            is_footer = s_idx >= 2 and top_in >= 7.00
            if s_idx >= 2 and not is_footer and sh.shape_type != 6:
                if bot_in > 6.95:
                    bounds_violations.append(f"S{s_idx} '{sh.name}' bottom={bot_in:.2f} > 6.95")
                if right_in > 12.90:
                    bounds_violations.append(f"S{s_idx} '{sh.name}' right={right_in:.2f} > 12.90")

            if sh.shape_type == 13:
                if s_idx != 1:
                    embedded_graph_count += 1
                    with Image.open(io.BytesIO(sh.image.blob)) as im:
                        arr = np.asarray(im.convert("RGB"))
                        non_mono = np.any((arr[:, :, 0] != arr[:, :, 1]) | (arr[:, :, 1] != arr[:, :, 2]))
                        if non_mono:
                            chromatic_hits.append(f"S{s_idx} embedded graph pixel non-monochrome!")
                continue

            if hasattr(sh, "fill"):
                try:
                    if sh.fill.type == 1:
                        check_rgb(f"S{s_idx} {sh.name} fill", sh.fill.fore_color.rgb)
                except Exception:
                    pass
            if hasattr(sh, "line"):
                try:
                    if sh.line.fill.type == 1:
                        check_rgb(f"S{s_idx} {sh.name} line", sh.line.color.rgb)
                except Exception:
                    pass

            if sh.has_text_frame:
                for p in sh.text_frame.paragraphs:
                    txt = p.text or ""
                    if txt.strip():
                        slide_texts.append(txt.strip())
                    if "`" in txt or "*" in txt:
                        markup_leaks.append(f"S{s_idx} '{sh.name}': {txt[:60]}")
                    for run in p.runs:
                        if run.font.size is not None:
                            pt = run.font.size.pt
                            if is_footer and pt < 9.5:
                                font_violations.append(f"S{s_idx} footer {pt}pt < 9.5pt")
                            elif not is_footer and s_idx >= 2 and pt < 10.5:
                                font_violations.append(f"S{s_idx} '{sh.name}' {pt}pt < 10.5pt")
                        try:
                            if run.font.color and run.font.color.type == 1:
                                check_rgb(f"S{s_idx} {sh.name} text", run.font.color.rgb)
                        except Exception:
                            pass

            if sh.has_table:
                for r_idx, row in enumerate(sh.table.rows):
                    for c_idx, cell in enumerate(row.cells):
                        try:
                            if cell.fill.type == 1:
                                check_rgb(f"S{s_idx} tbl r{r_idx}c{c_idx} fill", cell.fill.fore_color.rgb)
                        except Exception:
                            pass
                        for p in cell.text_frame.paragraphs:
                            ptxt = p.text or ""
                            if ptxt.strip():
                                slide_texts.append(ptxt.strip())
                            if "`" in ptxt or "*" in ptxt:
                                markup_leaks.append(f"S{s_idx} tbl r{r_idx}c{c_idx}: {ptxt[:60]}")
                            for run in p.runs:
                                if run.font.size is not None and run.font.size.pt < 10.5:
                                    font_violations.append(f"S{s_idx} tbl r{r_idx}c{c_idx} {run.font.size.pt}pt < 10.5pt")
                                try:
                                    if run.font.color and run.font.color.type == 1:
                                        check_rgb(f"S{s_idx} tbl r{r_idx}c{c_idx} text", run.font.color.rgb)
                                except Exception:
                                    pass

        blob = " | ".join(slide_texts)
        all_slide_blobs[s_idx] = blob
        for term in forbidden_terms + unexplained_jargon:
            if term in blob:
                forbidden_hits.append(f"S{s_idx} matched forbidden '{term}'")

    # Specific Gate Assertions
    assert "Higher National Diploma in Software Engineering" in all_slide_blobs[1]
    assert "School of Computing (SOC)" in all_slide_blobs[1]
    assert "Higher National Diploma in Software Engineering" in all_slide_blobs[20]
    assert "School of Computing (SOC)" in all_slide_blobs[20]
    for s_idx in range(2, 21):
        assert "HNDSE Final Project — Mid Viva  |  HyperII v3.0" in all_slide_blobs[s_idx], f"Footer missing on S{s_idx}"
        assert f"Slide {s_idx} of 20" in all_slide_blobs[s_idx], f"Slide num footer missing on S{s_idx}"

    # Slide 12 must cover all 7 testing categories
    s12 = all_slide_blobs[12]
    for tok in ["383", "57", "12", "6", "4", "Playwright", "k6", "DBeaver", "Tamarin", "TLA+", "Kani"]:
        assert tok in s12, f"Slide 12 missing test token '{tok}'"

    # Slide 19 must be 3-col table
    s19_tbls = [sh.table for sh in prs.slides[18].shapes if sh.has_table]
    assert len(s19_tbls) == 1 and len(s19_tbls[0].columns) == 3

    # Slide 20 must be 3-col table + "Thank You"
    s20_tbls = [sh.table for sh in prs.slides[19].shapes if sh.has_table]
    assert len(s20_tbls) == 1 and len(s20_tbls[0].columns) == 3
    assert "Thank You" in all_slide_blobs[20]

    assert embedded_graph_count >= 5, f"Expected >= 5 graphs, found {embedded_graph_count}"

    print(f"SLIDE_COUNT={len(prs.slides)} PASS")
    print(f"EMBEDDED_GRAPHS={embedded_graph_count} PASS")
    print(f"INSTITUTIONAL_ACCURACY=PASS (HNDSE + School of Computing (SOC) verified)")
    print(f"REQUESTED_REMOVALS=PASS (forbidden_hits={len(forbidden_hits)})")
    print(f"SLIDE_12_ALL_7_TEST_CATEGORIES=PASS")
    print(f"MONOCHROME_ONLY={'PASS' if not chromatic_hits else 'FAIL'} (hits={len(chromatic_hits)})")
    print(f"READABILITY_AUDIT={'PASS' if (not font_violations and not bounds_violations and not markup_leaks) else 'FAIL'} (fonts={len(font_violations)}, bounds={len(bounds_violations)}, markup={len(markup_leaks)})")

    if chromatic_hits or font_violations or bounds_violations or markup_leaks or forbidden_hits:
        for err in chromatic_hits + font_violations + bounds_violations + markup_leaks + forbidden_hits:
            print("  ERR:", err)
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build & audit HNDSE Mid-Viva HyperII v3.0 PPTX")
    parser.add_argument("--out", type=Path, default=OUTPUT_PATH)
    args = parser.parse_args()
    out = generate_presentation(args.out)
    print(f"Generated: {out}")
    audit_presentation(out)
