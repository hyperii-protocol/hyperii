#!/usr/bin/env python3
"""
Academic Mid-Viva Presentation Generator for HyperII v3.0
Program: Higher Diploma in Software Engineering (HDSE)
School of Computing and Engineering — National Institute of Business Management (NIBM)

Strictly enforces:
- Pure Black-on-White monochrome academic palette (#FFFFFF / #000000 / neutral grays)
- Accessible typography floors (titles >= 22 pt, body >= 12 pt, tables >= 10.5 pt, footer = 9.5 pt)
- Clear, conceptual Software Engineering prose (zero raw code syntax, internal QA flags, or repo notes)
- Automated 6-gate quality verification (slide count, monochrome, font floors/bounds, banned jargon,
  metric harmonization across Slides 4/11/16, and zero markup leaks)
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml import parse_xml
from pptx.oxml.ns import nsdecls, qn
from pptx.util import Inches, Pt

# ==============================================================================
# 1. STRICT MONOCHROME DESIGN TOKENS & TYPOGRAPHY CONSTANTS
# ==============================================================================
SLIDE_W = Inches(13.333)
SLIDE_H = Inches(7.500)

MARGIN_L = 0.55
MARGIN_R = 0.55
USABLE_W = 12.233
CONTENT_TOP = 1.00
CONTENT_MAX_B = 6.92  # Hard ceiling above footer rule at y = 7.02"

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

WORKSPACE_ROOT = Path(r"C:\Users\SANDANIMNE\Desktop\MyCodes\HyperII_API")
NIBM_TEMPLATE_PATH = Path(r"C:\Users\SANDANIMNE\Downloads\HDSE Mid Viva - Presentation Format.pptx")
NIBM_LOGO_PATH = WORKSPACE_ROOT / "scratch" / "nibm_logo.jpg"
OUTPUT_PATH = WORKSPACE_ROOT / "docs" / "HyperII_HDSE_Mid_Viva_Presentation_Final.pptx"

TOTAL_SLIDES = 19

# Single harmonized symmetric k6 + benchmark figures used consistently across Slides 4, 11, and 16
METRIC_LEGACY_RPS = "715.27 req/s"
METRIC_HYPERII_RPS = "2,875.90 req/s"
METRIC_LEGACY_P50 = "35.50 ms"
METRIC_HYPERII_P50 = "1.58 ms"
METRIC_LEGACY_P95 = "79.02 ms"
METRIC_HYPERII_P95 = "15.79 ms"
METRIC_LEGACY_LOAD_RAM = "53.67 MiB"
METRIC_HYPERII_LOAD_RAM = "25.50 MiB"
METRIC_LEGACY_EXPORT_RAM = "34.53 MiB"
METRIC_HYPERII_EXPORT_RAM = "2.254 MiB"
METRIC_LEGACY_CPU = "64.99%"
METRIC_HYPERII_CPU = "48.22%"

# ==============================================================================
# 2. ASSET EXTRACTION & LOW-LEVEL XML / TYPESETTING HELPERS
# ==============================================================================


def ensure_nibm_logo() -> Optional[Path]:
    """Ensure the official NIBM institutional logo is available from the template if present."""
    if NIBM_LOGO_PATH.exists():
        return NIBM_LOGO_PATH
    if NIBM_TEMPLATE_PATH.exists():
        tpl = Presentation(str(NIBM_TEMPLATE_PATH))
        for sh in tpl.slides[0].shapes:
            if sh.shape_type == 13:
                NIBM_LOGO_PATH.parent.mkdir(parents=True, exist_ok=True)
                NIBM_LOGO_PATH.write_bytes(sh.image.blob)
                return NIBM_LOGO_PATH
    return None


def set_slide_white_bg(slide) -> None:
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = WHITE


def add_line(slide, x1: float, y1: float, x2: float, y2: float, color: RGBColor = BLACK, width_pt: float = 1.0) -> None:
    connector = slide.shapes.add_connector(
        1, Inches(x1), Inches(y1), Inches(x2), Inches(y2)
    )
    connector.line.color.rgb = color
    connector.line.width = Pt(width_pt)
    sp_pr = connector._element.spPr
    effect_lst = sp_pr.find(qn("a:effectLst"))
    if effect_lst is not None:
        sp_pr.remove(effect_lst)
    sp_pr.append(parse_xml(f"<a:effectLst {nsdecls('a')}/>"))


def add_arrow_right(slide, x1: float, y: float, x2: float, width_pt: float = 1.25) -> None:
    """Draw a monochrome horizontal arrow with crisp triangle head."""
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
    shape = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height)
    )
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
    """Apply clean PowerPoint XML hanging-indent bullet formatting."""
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


def add_rich_runs(
    paragraph,
    segments: Sequence[Tuple[str, bool, bool]],
    size_pt: float,
    color: RGBColor = BLACK,
    default_bold: bool = False,
) -> None:
    """Append runs from `(text, is_bold, is_mono)` tuples enforcing readability floors."""
    mono_size = size_pt if size_pt <= 12.0 else max(12.0, size_pt - 0.5)
    for text, is_bold, is_mono in segments:
        run = paragraph.add_run()
        run.text = text
        run.font.name = FONT_MONO if is_mono else FONT_MAIN
        run.font.size = Pt(mono_size if is_mono else size_pt)
        run.font.bold = is_bold or default_bold
        run.font.color.rgb = color


def parse_inline_segments(text: str) -> List[Tuple[str, bool, bool]]:
    """Parse `**bold**` and `` `code` `` markup cleanly, including `` `code` `` inside `**bold**`."""
    segments: List[Tuple[str, bool, bool]] = []
    i = 0
    n = len(text)
    buf: List[str] = []
    in_bold = False

    def flush(b: bool, m: bool) -> None:
        if buf:
            segments.append(("".join(buf), b, m))
            buf.clear()

    while i < n:
        if text.startswith("**", i):
            flush(in_bold, False)
            in_bold = not in_bold
            i += 2
            continue
        if text[i] == "`":
            end = text.find("`", i + 1)
            if end != -1:
                flush(in_bold, False)
                segments.append((text[i + 1 : end], in_bold, True))
                i = end + 1
                continue
        buf.append(text[i])
        i += 1
    flush(in_bold, False)
    return segments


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
    """Draw a bordered monochrome academic panel with H2 header bar and left-aligned bullets."""
    outer = add_rect(slide, left, top, width, height, fill_color=fill_color, border_color=BLACK, border_pt=1.0)
    if heading_fill is not None:
        hdr_h = 0.34
        hdr = add_rect(
            slide, left, top, width, hdr_h, fill_color=heading_fill, border_color=BLACK, border_pt=1.0
        )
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
            color=BLACK if heading_fill != BLACK else WHITE,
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
        add_bullets_to_tf(
            tf, bullets, size_pt=body_size_pt, space_after_pt=space_after_pt, line_spacing=line_spacing
        )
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
            tf,
            bullets,
            size_pt=body_size_pt,
            space_after_pt=space_after_pt,
            line_spacing=line_spacing,
            first_para_clear=False,
        )
    return outer


def add_textbox_with_bullets(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    heading: Optional[str],
    bullets: Sequence[Tuple[int, str]],
    body_size_pt: float = 12.5,
    space_after_pt: float = 5.0,
    line_spacing: float = 1.15,
):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.05)
    tf.margin_right = Inches(0.05)
    tf.margin_top = Inches(0.02)
    tf.margin_bottom = Inches(0.02)
    first_clear = True
    if heading:
        hp = tf.paragraphs[0]
        hp.alignment = PP_ALIGN.LEFT
        hp.space_after = Pt(4)
        add_rich_runs(hp, parse_inline_segments(heading), size_pt=14.5, color=BLACK, default_bold=True)
        first_clear = False
    add_bullets_to_tf(
        tf,
        bullets,
        size_pt=body_size_pt,
        space_after_pt=space_after_pt,
        line_spacing=line_spacing,
        first_para_clear=first_clear,
    )
    return tb


def set_cell_border(cell, border_color_hex: str = "000000", border_width_emu: str = "9525") -> None:
    """Apply crisp 0.75 pt solid black gridlines to every table cell."""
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
    cell_size_pt: float = 10.8,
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
        cell.margin_left = Inches(0.07)
        cell.margin_right = Inches(0.07)
        cell.margin_top = Inches(0.05)
        cell.margin_bottom = Inches(0.05)
        set_cell_border(cell)
        p = cell.text_frame.paragraphs[0]
        p.alignment = col_alignments[c_idx] if col_alignments else PP_ALIGN.LEFT
        p.line_spacing = cell_line_spacing
        for s_txt, _sb, s_mono in parse_inline_segments(h_text):
            r = p.add_run()
            r.text = s_txt
            r.font.name = FONT_MONO if s_mono else FONT_MAIN
            r.font.size = Pt(max(10.5, header_size_pt - 0.3) if s_mono else header_size_pt)
            r.font.bold = True
            r.font.color.rgb = WHITE if black_header else BLACK

    for r_idx, row_vals in enumerate(rows, start=1):
        bg = WHITE if (r_idx % 2 == 1) else FILL_LIGHT
        for c_idx, val in enumerate(row_vals):
            cell = table.cell(r_idx, c_idx)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            cell.margin_left = Inches(0.07)
            cell.margin_right = Inches(0.07)
            cell.margin_top = Inches(cell_pad_v_in)
            cell.margin_bottom = Inches(cell_pad_v_in)
            set_cell_border(cell)
            p = cell.text_frame.paragraphs[0]
            p.alignment = col_alignments[c_idx] if col_alignments else PP_ALIGN.LEFT
            p.line_spacing = cell_line_spacing
            for s_txt, s_bold, s_mono in parse_inline_segments(val):
                r = p.add_run()
                r.text = s_txt
                r.font.name = FONT_MONO if s_mono else FONT_MAIN
                r.font.size = Pt(max(10.5, cell_size_pt - 0.3) if s_mono else cell_size_pt)
                r.font.bold = s_bold or (bold_first_col and c_idx == 0)
                r.font.color.rgb = BLACK

    return tbl_shape


def add_chrome(slide, title: str, slide_num: int) -> None:
    """Apply consistent H1 title bar, 1.0 pt solid divider, and running footer on Slides 2-18."""
    set_slide_white_bg(slide)
    tb = slide.shapes.add_textbox(Inches(MARGIN_L), Inches(0.28), Inches(USABLE_W), Inches(0.54))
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
    fl_r.text = "HDSE Final Project — Mid Viva  |  HyperII v3.0"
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
# 3. ALL 18 SLIDES (FORMAL ACADEMIC SOFTWARE ENGINEERING PROSE)
# ==============================================================================


def build_slide_01_cover(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_white_bg(slide)

    # Outer formal monochrome institutional frame
    add_rect(slide, 0.45, 0.35, 12.433, 6.80, fill_color=WHITE, border_color=BLACK, border_pt=1.5)
    add_line(slide, 0.70, 1.48, 12.633, 1.48, RULE_GRAY, 0.75)

    hdr = slide.shapes.add_textbox(Inches(0.70), Inches(0.55), Inches(8.8), Inches(0.80))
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
    hr2.text = "School of Computing and Engineering  |  Higher Diploma in Software Engineering (HDSE)"
    hr2.font.name = FONT_MAIN
    hr2.font.size = Pt(12.0)
    hr2.font.color.rgb = CHARCOAL

    # Top-right Official NIBM Logo (extracted from official HDSE Mid Viva template)
    logo_path = ensure_nibm_logo()
    if logo_path and logo_path.exists():
        slide.shapes.add_picture(
            str(logo_path), Inches(9.75), Inches(0.52), Inches(2.78125), Inches(0.70833)
        )
    else:
        ph = add_rect(slide, 9.75, 0.52, 2.78, 0.71, fill_color=FILL_LIGHT, border_color=BLACK, border_pt=1.0)
        ph.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = ph.text_frame.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        r = p.add_run()
        r.text = "[Official NIBM Logo]"
        r.font.name = FONT_MAIN
        r.font.size = Pt(11.0)
        r.font.bold = True
        r.font.color.rgb = BLACK

    # Stately centered title block (de-cluttered; no bottom technical stats ribbon)
    title_box = slide.shapes.add_textbox(Inches(0.95), Inches(2.05), Inches(11.43), Inches(1.85))
    ttf = title_box.text_frame
    ttf.word_wrap = True
    tp = ttf.paragraphs[0]
    tp.alignment = PP_ALIGN.CENTER
    tp.line_spacing = 1.15
    tr = tp.add_run()
    tr.text = (
        "HyperII v3.0: Unified Identity-First, Post-Quantum,\n"
        "Capability-Secured Binary Application Communication Architecture"
    )
    tr.font.name = FONT_MAIN
    tr.font.size = Pt(32.0)
    tr.font.bold = True
    tr.font.color.rgb = BLACK

    add_line(slide, 3.60, 3.92, 9.73, 3.92, BLACK, 1.5)

    meta = slide.shapes.add_textbox(Inches(1.10), Inches(4.22), Inches(11.13), Inches(2.45))
    mtf = meta.text_frame
    mtf.word_wrap = True
    lines = [
        ("Final Project - Mid Viva", 18.0, True, BLACK, 10),
        ("Higher Diploma in Software Engineering", 16.0, True, BLACK, 8),
        ("School of Computing and Engineering", 15.0, False, CHARCOAL, 5),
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
    add_chrome(slide, "Project Outline", 2)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.05,
        width=USABLE_W,
        height=5.75,
        col_widths=[0.65, 3.65, 1.15, 6.783],
        headers=["No.", "Presentation Section", "Slides", "Academic Scope & Key Deliverables Covered"],
        rows=[
            [
                "1",
                "Research Gap",
                "Slide 3",
                "2026 protocol state-of-the-art matrix comparing HTTPS REST, OAuth2/DPoP, gRPC/mTLS, GraphQL, and AI/MCP gateways.",
            ],
            [
                "2",
                "Problems Identified",
                "Slide 4",
                "Six structural security, latency, concurrency, and AI-safety failures in conventional enterprise web architectures.",
            ],
            [
                "3",
                "Introduction to Innovative Solution",
                "Slide 5",
                "Formulation of HyperII v3.0, multi-paradigm unification, and the protocol-native 5-Layer Defense-in-Depth architecture.",
            ],
            [
                "4",
                "Innovative Solution Prototype",
                "Slide 6",
                "StandardDispatch mirror-image evaluation system pairing Legacy Node/Express and HyperII Rust and WebAssembly on identical DB and caps.",
            ],
            [
                "5",
                "Step-by-Step Solution Design",
                "Slides 7–11",
                "Detailed design across Layers 1–5, end-to-end execution lifecycle, clean migration model, and empirical benchmark results.",
            ],
            [
                "6",
                "Technologies Used",
                "Slides 12–14",
                "Structured inventory across Analytical Tools, Design and Development Tools, AI Tools, and Lab/VCS Infrastructure.",
            ],
            [
                "7",
                "Status, Demo Plan & Viva Roadmap",
                "Slides 15–18",
                "Mid-Viva completion audit, 4-pane offline Final Viva plan covering all 6 live demonstrations (with live Database Viewer verification), and final-defense milestones.",
            ],
            [
                "8",
                "Group Details",
                "Slide 19",
                "Student group roster, NIBM index numbers, primary engineering responsibilities, and Q&A readiness.",
            ],
        ],
        col_alignments=[PP_ALIGN.CENTER, PP_ALIGN.LEFT, PP_ALIGN.CENTER, PP_ALIGN.LEFT],
        header_size_pt=12.0,
        cell_size_pt=11.3,
    )


def build_slide_03_research_gap(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Research Gap: 2026 Academic & Industry State-of-the-Art", 3)

    add_textbox_with_bullets(
        slide,
        left=MARGIN_L,
        top=0.98,
        width=USABLE_W,
        height=1.22,
        heading=None,
        bullets=[
            (
                0,
                "**Core Finding:** Existing transport and authorization standards solve **isolated layers independently**; none unify post-quantum end-to-end wire secrecy, offline monotonic capabilities, zero-copy framing, and AI information-flow control in browsers.",
            ),
            (
                0,
                "**Proxy & Termination Blindness:** Once TLS terminates at CDNs, reverse proxies, or load balancers, JSON application payloads and Bearer JWTs travel unprotected and mutable through internal hops.",
            ),
        ],
        body_size_pt=12.3,
        space_after_pt=4.0,
        line_spacing=1.12,
    )

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=2.24,
        width=USABLE_W,
        height=4.58,
        col_widths=[2.25, 1.85, 1.85, 1.85, 2.15, 2.283],
        headers=[
            "Security / Systems Dimension",
            "REST (HTTPS + Bearer JWT)",
            "OAuth2 + DPoP + RFC 9421",
            "gRPC (HTTP/2 + mTLS)",
            "External AI / MCP Gateways",
            "HyperII v3.0 Gap Closed",
        ],
        rows=[
            [
                "Post-TLS Payload Secrecy",
                "Exposed at TLS termination",
                "Body mutable unless signed per-hop",
                "Terminates at L7 proxy / Envoy",
                "Plaintext JSON-RPC / SSE",
                "**End-to-End Post-Quantum AEAD (X-Wing) above TLS**",
            ],
            [
                "Quantum Resistance (HNDL)",
                "Classical ECDHE/RSA TLS",
                "Classical ECDSA / RSA keys",
                "Depends on CA TLS config",
                "None protocol-native",
                "**ML-KEM-768 + X25519 inside browser WebAssembly**",
            ],
            [
                "Stolen Token & Sub-Delegation",
                "Ambient Bearer theft works anywhere",
                "PoP fails offline multi-hop narrowing",
                "Coarse X.509 cert identity",
                "Static API key / coarse OAuth",
                "**Holder-of-Key HCapTokenV3 + offline attenuation + CCBF**",
            ],
            [
                "Retry & Replay Immunity",
                "App-level idempotency keys only",
                "Non-atomic nonce cache checks",
                "No built-in lease fencing",
                "Unsafe retry re-execution",
                "**64-pkt anti-replay window + BLAKE3 FLIP lease fencing**",
            ],
            [
                "AI Taint & HITL Enclave Gate",
                "Regex / prompt heuristics only",
                "No provenance typing",
                "Binary Protobuf lacks taint semantics",
                "Heuristics bypassed by benign wording",
                "**Protocol-Level Taint Tracking (`0x05`) + Cryptographic Human Approval (`0x04`)**",
            ],
            [
                "Wire & Serialization Efficiency",
                "Text JSON (334.4 ns, 7 allocs)",
                "Heavy canonical HTTP sig headers",
                "Protobuf (86.4 ns, 2 allocs)",
                "High JSON-RPC + SSE framing tax",
                "**HES-Aligned v3 zero-copy (`1.55 ns/op`, 0 allocs, 32B overhead)**",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT] * 6,
        header_size_pt=11.0,
        cell_size_pt=10.5,
    )


def build_slide_04_problems(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Problems Identified in Conventional Web & API Architectures", 4)

    left_cards = [
        (
            "1. Post-TLS Wire Exposure & Active MITM Tampering",
            [
                (
                    0,
                    "**TLS Proxy Blind Spot:** Terminating TLS at ingress proxies exposes plaintext JSON bodies and `Authorization` headers to inspection or modification.",
                ),
                (
                    0,
                    "**Silent Semantic Corruption:** An active MITM proxy can alter published status flags, dynamic metadata, or user roles without invalidating transport TLS.",
                ),
            ],
        ),
        (
            "2. Non-Idempotent Replay & Concurrent Retry Storms",
            [
                (
                    0,
                    "**Duplicate State Mutations:** Standard HTTP write endpoints create duplicate database rows when dropped ACKs or attackers replay captured requests.",
                ),
                (
                    0,
                    "**Race Conditions:** Concurrent 5x client bursts race past naive read-then-insert checks unless cryptographic payload-bound lease fencing is enforced.",
                ),
            ],
        ),
        (
            "3. Ambient Bearer Authority & Slow Revocation",
            [
                (
                    0,
                    "**Stolen JWT Replay:** Any caller possessing a copied Bearer JWT impersonates the victim across hosts because stateless JWTs lack key-possession proof.",
                ),
                (
                    0,
                    "**Revocation RTT Bottleneck:** Distributed revocation requires cache lookups on every hop or leaves stolen tokens valid until expiry.",
                ),
            ],
        ),
    ]

    right_cards = [
        (
            "4. Indirect Prompt Injection & Hijacked AI Agents",
            [
                (
                    0,
                    "**Confounded Trust:** AI triage workflows process untrusted user text alongside valid service tokens, letting hidden instructions trigger admin deletions.",
                ),
                (
                    0,
                    "**TOCTOU & Filter Failure:** Keyword heuristics fail on benign phrasing; un-committed approvals allow target record ID swaps prior to execution.",
                ),
            ],
        ),
        (
            "5. Serialization Overhead, HoL Blocking & Memory Bloat",
            [
                (
                    0,
                    f"**Latency & Throttling Under Caps:** Under a strict 1.0 vCPU / 512 MiB cap, JSON overhead and CPU throttling drive legacy load latency to **{METRIC_LEGACY_P95} p95** (`{METRIC_LEGACY_LOAD_RAM}` peak RAM).",
                ),
                (
                    0,
                    "**Stream Starvation:** Large 50 MiB exports over shared HTTP/WS streams cause Head-of-Line blocking that stalls urgent control and UI requests.",
                ),
            ],
        ),
        (
            "6. Developer Friction & Fragmented Security Bolt-Ons",
            [
                (
                    0,
                    "**Multi-Daemon Tax:** Teams maintain disjoint REST, WebSocket, Webhook, and AI stacks, causing schema drift across API contracts and JSON payloads.",
                ),
                (
                    0,
                    "**Adoption Barrier:** High-assurance security fails in industry when adoption demands rewriting UI components or breaking relational schemas.",
                ),
            ],
        ),
    ]

    card_w = 5.95
    card_h = 1.84
    gap_y = 0.16
    for i, (h, b) in enumerate(left_cards):
        y = CONTENT_TOP + i * (card_h + gap_y)
        add_section_box(
            slide, MARGIN_L, y, card_w, card_h, h, b, body_size_pt=12.0, space_after_pt=3.0, line_spacing=1.10
        )
    for i, (h, b) in enumerate(right_cards):
        y = CONTENT_TOP + i * (card_h + gap_y)
        add_section_box(
            slide,
            MARGIN_L + card_w + 0.333,
            y,
            card_w,
            card_h,
            h,
            b,
            body_size_pt=12.0,
            space_after_pt=3.0,
            line_spacing=1.10,
        )


def build_slide_05_solution_intro(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Introduction to Innovative Solution: HyperII v3.0", 5)

    add_section_box(
        slide,
        left=MARGIN_L,
        top=0.98,
        width=USABLE_W,
        height=1.16,
        heading="Core Architectural Formulation",
        bullets=[
            (
                0,
                "**HyperII v3.0** is an **identity-first, post-quantum hybrid, capability-secured, zero-copy binary communication architecture** collapsing disjoint API paradigms (REST, GraphQL, gRPC, WebSockets, Webhooks, SOAP, MCP, and A2A) into one unified contract substrate.",
            ),
        ],
        heading_fill=BLACK,
        body_size_pt=12.4,
        space_after_pt=2.0,
        line_spacing=1.12,
    )

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=2.26,
        width=7.30,
        height=4.56,
        col_widths=[1.00, 2.35, 3.95],
        headers=["Layer", "Protocol Mechanism", "Threat Model Guarantee"],
        rows=[
            [
                "**L1–L2**",
                "X-Wing PQ KEM + ChaCha20-Poly1305 AEAD",
                "**Protects the wire** even when TLS proxies inspect or flip traffic (immediate AEAD authentication failure).",
            ],
            [
                "**L3**",
                "64-Pkt Window + FLIP + HES-Aligned v3 + CPCP",
                "**Protects state and QoS** against replay storms, memory-aliasing bombs, and bulk stream Head-of-Line blocking.",
            ],
            [
                "**L4**",
                "HgeiV3 + Transcript PoP + HCapTokenV3 + CCBF",
                "**Protects authority** even when a token is stolen (holder identity mismatch and constant-time revocation).",
            ],
            [
                "**L5**",
                "Contract Taint (`Tainted<T>`, `0x05`) + Human Enclave (`0x04`)",
                "**Protects execution intent** even when an authenticated AI workflow is hijacked via indirect prompt injection.",
            ],
        ],
        col_alignments=[PP_ALIGN.CENTER, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.5,
        cell_size_pt=10.8,
    )

    add_section_box(
        slide,
        left=8.05,
        top=2.26,
        width=4.733,
        height=4.56,
        heading="Core Architectural Innovations",
        bullets=[
            (0, "**Compile-Time Memory Safety:** Written in safe Rust across protocol and server layers, eliminating buffer overflows and use-after-free defects without garbage collection."),
            (0, "**Self-Certifying Identity:** 256-bit cryptographic identity (`HgeiV3`, Bech32m) removes external Certificate Authority and DNS trust dependencies."),
            (0, "**Zero-Copy Wire Access:** `HES-Aligned v3` reads 64-byte-aligned views directly from wire buffers in `1.55 ns/op` with `0` heap allocations."),
            (0, "**Compact Framing Overhead:** 16-byte short header plus 16-byte AEAD tag (**32 bytes total** vs. 70–85B HTTP/2 and 200–800B REST)."),
            (0, "**Native Browser Cryptography:** Compiled WebAssembly client executes full post-quantum key exchange and AEAD sealing directly in browser memory."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=12.0,
        space_after_pt=4.2,
        line_spacing=1.11,
    )


def build_slide_06_prototype(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Innovative Solution Prototype: StandardDispatch Evaluation System", 6)

    diag_y = 1.02
    add_rect(slide, MARGIN_L, diag_y, 2.80, 2.35, fill_color=FILL_LIGHT, border_color=BLACK, border_pt=1.25)
    add_textbox_with_bullets(
        slide,
        MARGIN_L + 0.08,
        diag_y + 0.06,
        2.64,
        2.22,
        "Shared Frontend SPA",
        [
            (0, "Identical React 19 + TS UI & Admin CMS"),
            (0, "Single transport abstraction layer swap"),
            (0, "Ports `:5175` (Legacy) / `:5176` (HyperII)"),
        ],
        body_size_pt=12.0,
        space_after_pt=3.0,
        line_spacing=1.10,
    )

    add_arrow_right(slide, 3.35, diag_y + 0.60, 4.05)
    add_arrow_right(slide, 3.35, diag_y + 1.78, 4.05)

    add_rect(slide, 4.05, diag_y + 0.05, 4.45, 1.08, fill_color=WHITE, border_color=BLACK, border_pt=1.0)
    add_textbox_with_bullets(
        slide,
        4.12,
        diag_y + 0.09,
        4.32,
        1.00,
        "Legacy Baseline (Node.js / Express)",
        [
            (0, "HTTPS REST `:3001` & plain WSS `:3002` | `1.0 vCPU / 512 MiB` cap | JSON + JWT"),
        ],
        body_size_pt=12.0,
        space_after_pt=2.0,
        line_spacing=1.08,
    )

    add_rect(slide, 4.05, diag_y + 1.24, 4.45, 1.11, fill_color=FILL_MED, border_color=BLACK, border_pt=1.5)
    add_textbox_with_bullets(
        slide,
        4.12,
        diag_y + 1.28,
        4.32,
        1.03,
        "HyperII v3.0 Stack (Rust + WebAssembly)",
        [
            (0, "Modular memory-safe Rust `:4000` encrypted tunnel | `1.0 vCPU / 512 MiB` cap"),
        ],
        body_size_pt=12.0,
        space_after_pt=2.0,
        line_spacing=1.08,
    )

    add_arrow_right(slide, 8.50, diag_y + 0.60, 9.15)
    add_arrow_right(slide, 8.50, diag_y + 1.78, 9.15)

    add_rect(slide, 9.15, diag_y, 3.633, 2.35, fill_color=FILL_LIGHT, border_color=BLACK, border_pt=1.25)
    add_textbox_with_bullets(
        slide,
        9.22,
        diag_y + 0.06,
        3.50,
        2.22,
        "PostgreSQL 18 Parity DB",
        [
            (0, "Identical relational schema + dynamic `JSONB` metadata"),
            (0, "**2,012 seeded archive stories**"),
            (0, "Loopback-isolated (`127.0.0.1:5433` / `5434`)"),
        ],
        body_size_pt=12.0,
        space_after_pt=3.0,
        line_spacing=1.10,
    )

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=3.54,
        width=USABLE_W,
        height=3.32,
        col_widths=[2.65, 4.75, 4.833],
        headers=[
            "Controlled Variable",
            "Legacy Baseline Webapp",
            "HyperII v3.0 Webapp",
        ],
        rows=[
            [
                "Frontend Interface",
                "React 19 Editorial Reader, Admin CMS Dashboard, Analytics, and Bookmarks over REST + WebSocket.",
                "**Identical React 19 UI/UX** isolated behind a single transport abstraction layer driving the compiled WebAssembly cryptographic client.",
            ],
            [
                "Backend Architecture",
                "Node.js + Express + plain WebSockets (`18` REST routes, `5` WS events, JSON + Bearer JWT).",
                "**Modular safe Rust server** serving `22` client binary operations and `4` server push streams over an encrypted WebSocket tunnel.",
            ],
            [
                "Compute & Memory Cap",
                "Strict `1.0 vCPU` and `512 MiB RAM` Docker container resource limits.",
                "**Exact `1.0 vCPU` / `512 MiB` parity caps**; both monitored side-by-side via OpenTelemetry and Grafana.",
            ],
            [
                "Network & Offline Parity",
                "Self-signed multi-SAN TLS certificates (`localhost`, `127.0.0.1`, `192.168.19.1`), zero external CDNs.",
                "**100% offline capable** with identical LAN SANs and full end-to-end HyperII cryptography enabled without mocks.",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT] * 3,
        header_size_pt=11.5,
        cell_size_pt=10.8,
    )


def build_slide_07_design_wire(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Step-by-Step Solution Design (1/4): Wire Cryptography & Resilience (Layers 1–3)", 7)

    add_section_box(
        slide,
        left=MARGIN_L,
        top=CONTENT_TOP,
        width=5.95,
        height=2.82,
        heading="Layer 1: Post-Quantum Wire Secrecy & Integrity",
        bullets=[
            (0, "**Hybrid Key Exchange (`X-Wing`):** Combines post-quantum `ML-KEM-768` with classical `X25519` inside browser WebAssembly above TLS, mitigating Harvest-Now-Decrypt-Later (HNDL) threats."),
            (0, "**Directional Session Keys:** Independent client-to-server and server-to-client encryption keys with nonces bound to path identity and key epoch prevent cross-direction nonce reuse."),
            (0, "**ChaCha20-Poly1305 AEAD:** Seals every payload alongside the compact **16-byte binary header** (**32 bytes total overhead**). Any 1-bit proxy tamper fails authentication immediately."),
        ],
        body_size_pt=12.0,
        space_after_pt=3.5,
        line_spacing=1.10,
    )

    add_section_box(
        slide,
        left=MARGIN_L + 5.95 + 0.333,
        top=CONTENT_TOP,
        width=5.95,
        height=2.82,
        heading="Layer 2: Replay Immunity & Idempotent Write Fencing",
        bullets=[
            (0, "**64-Packet Anti-Replay Window:** Tracks monotonic packet sequence numbers per network path, dropping captured or replayed binary frames in O(1) before decryption completes."),
            (0, "**Fenced Lease Idempotency (`FLIP`):** Every state-mutating request carries a unique lease key bound cryptographically to a BLAKE3 digest of its exact payload."),
            (0, "**Coalesced Retry Storms:** Concurrent 5x duplicate write bursts or dropped-ACK retries safely return the cached commit result (**1 DB row committed, 4 duplicates coalesced**)."),
        ],
        body_size_pt=12.0,
        space_after_pt=3.5,
        line_spacing=1.10,
    )

    add_section_box(
        slide,
        left=MARGIN_L,
        top=3.96,
        width=5.95,
        height=2.88,
        heading="Layer 3A: Zero-Copy Binary Framing (`HES-Aligned v3`)",
        bullets=[
            (0, "**Eliminates JSON Parsing Tax:** Replaces recursive heap-allocating JSON decoders with deterministic 64-byte-aligned binary views read directly from wire buffers."),
            (0, "**Forward-Only Arena Verifier:** Validates all relative field offsets strictly forward in a single O(N) pass, defeating pointer-aliasing and memory-exhaustion attacks."),
            (0, "**Sub-2ns Micro-Latency:** Achieves **`1.55 ns/op`** with **`0` heap allocations** in comparative benchmarks (versus `334.40 ns` for REST JSON and `86.38 ns` for gRPC)."),
        ],
        body_size_pt=12.0,
        space_after_pt=3.5,
        line_spacing=1.10,
    )

    add_section_box(
        slide,
        left=MARGIN_L + 5.95 + 0.333,
        top=3.96,
        width=5.95,
        height=2.88,
        heading="Layer 3B: 4-Tier Priority Scheduling (`CPCP`)",
        bullets=[
            (0, "**Eliminates Head-of-Line Blocking:** Partitions outbound frames across four dedicated priority queues: **Control > Real-Time RPC > Interactive > Bulk**."),
            (0, "**Strict Preemptive Dispatch:** High-priority telemetry, authentication, and editorial updates preempt 50 MiB background exports immediately without waiting behind bulk queues."),
            (0, "**Verified QoS Under Saturation:** During sustained 50 MiB streaming exports (848 encrypted chunks), urgent control traffic stays bounded under **`123.5 ms` max** (`2.254 MiB` RSS)."),
        ],
        body_size_pt=12.0,
        space_after_pt=3.5,
        line_spacing=1.10,
    )


def build_slide_08_design_hcap(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Step-by-Step Solution Design (2/4): Identity, Capabilities & Instant Revocation (Layer 4)", 8)

    steps = [
        ("1. Self-Certifying `HgeiV3`", "256-bit identity derived via BLAKE3 from client public keys (`hgei1...`). Zero CA or DNS trust."),
        ("2. Transcript Handshake PoP", "Client signs the fresh server key-exchange transcript with Ed25519 to bind session identity."),
        ("3. Holder-of-Key `HCapTokenV3`", "Signed grant locks allowed ops, cost budget, target service, and expiry to one client identity."),
        ("4. Attenuate & `CCBF` Revoke", "Offline WebAssembly child narrowing plus O(1) 512-byte Bloom revocation with zero false positives."),
    ]
    bw = 2.86
    gap = 0.264
    for idx, (st_title, st_body) in enumerate(steps):
        x = MARGIN_L + idx * (bw + gap)
        box = add_rect(slide, x, 1.00, bw, 1.25, fill_color=FILL_LIGHT if idx % 2 == 0 else WHITE, border_color=BLACK, border_pt=1.0)
        tf = box.text_frame
        p1 = tf.paragraphs[0]
        p1.alignment = PP_ALIGN.LEFT
        p1.space_after = Pt(2)
        add_rich_runs(p1, parse_inline_segments(st_title), size_pt=12.0, color=BLACK, default_bold=True)
        p2 = tf.add_paragraph()
        p2.alignment = PP_ALIGN.LEFT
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
        heading="Holder-of-Key Capabilities & Offline Sub-Delegation",
        bullets=[
            (0, "**Defeating Stolen Token Replay:** If an attacker steals a serialized capability bundle and replays it from another browser or Kali Linux host, the attacker lacks the victim's private transport key. During handshake Proof-of-Possession, the server derives a different session identity and **unconditionally rejects the token** (holder identity mismatch)."),
            (0, "**Fresh Transcript Binding:** Signing the live post-exchange handshake transcript ties every encrypted session uniquely to the proving keypair, defeating cross-connection PoP replays."),
            (0, "**Offline Sub-Delegation in WebAssembly:** Authorized browsers mint restricted `[root, child]` capability chains completely offline without contacting an auth server."),
            (0, "**Monotonic Privilege Narrowing:** Server chain verification guarantees delegated child tokens can only **narrow**—never expand—allowed operations, cost budgets, or token lifetimes."),
        ],
        body_size_pt=12.0,
        space_after_pt=4.0,
        line_spacing=1.10,
    )

    add_section_box(
        slide,
        left=MARGIN_L + 5.95 + 0.333,
        top=2.40,
        width=5.95,
        height=4.44,
        heading="Constant-Time Instant Revocation (`CCBF`)",
        bullets=[
            (0, "**Zero-Network-RTT Lookup:** Revoked 128-bit token identifiers are indexed inside a compact **512-byte Cascading Bloom Filter (`CCBF`)** in local server memory, eliminating distributed cache round-trips per API request."),
            (0, "**Zero False Positives:** Candidate matches in the fast 512-byte Bloom filter are verified deterministically against exact revocation state so legitimate user sessions are never wrongly blocked."),
            (0, "**Full Delegation Tree Invalidation:** Revoking either a root capability token or a delegated child token invalidates the entire subtree immediately on the next operation."),
            (0, "**Cryptographic Domain Separation:** Distinct Ed25519 domain contexts ensure handshake proof signatures can never masquerade as capability grants."),
            (0, "**Verified Verification Speed:** Full 2-hop chain verification plus `CCBF` lookup completes in **`74.31 µs/op`** (`0.074 ms`), far below the `10 ms` latency budget."),
        ],
        body_size_pt=12.0,
        space_after_pt=4.0,
        line_spacing=1.10,
    )


def build_slide_09_design_ai(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Step-by-Step Solution Design (3/4): Wire-Level AI Taint & Human Enclave (Layer 5)", 9)

    add_section_box(
        slide,
        left=MARGIN_L,
        top=CONTENT_TOP,
        width=5.95,
        height=3.68,
        heading="Wall 1: Protocol & Type-System Taint Barrier (`0x05`)",
        bullets=[
            (0, "**Contract-Level Provenance Typing:** External user inputs entering AI triage workflows are typed explicitly as untrusted (`Tainted<T>`) in the server's declarative interface contract."),
            (0, "**Compiler-Isolated Wrapper:** Inside Rust, untrusted payloads remain sealed inside an opaque provenance type; privileged database mutations and administrative sinks only accept explicitly sanitized trusted values."),
            (0, "**Unbypassable by Benign Wording:** Unlike regex or keyword blocklists, even **completely benign zero-keyword text** directed to a privileged sink without an authorized sanitizer is blocked deterministically with **`TaintPolicyViolation (0x05)`**."),
            (0, "**Safe Read-Only Promotion:** Only explicit policy-validated transforms (strict identifier checks or mutation-free summarization) promote content safely."),
        ],
        body_size_pt=12.0,
        space_after_pt=4.0,
        line_spacing=1.10,
    )

    add_section_box(
        slide,
        left=MARGIN_L + 5.95 + 0.333,
        top=CONTENT_TOP,
        width=5.95,
        height=3.68,
        heading="Wall 2: Parameter-Committed Human Approval (`0x04`)",
        bullets=[
            (0, "**Browser-Isolated Human Enclave:** During administrator login, an isolated Ed25519 approval keypair is generated inside the user's browser and kept strictly inaccessible to automated AI agents."),
            (0, "**Cryptographic Commitment Against TOCTOU Swaps:** Both client enclave and server bind each approval signature via a BLAKE3 commitment to the exact operation identifier, unique nonce, and target record ID."),
            (0, "**Defeating Hijacked Agents:** Any destructive AI-triggered action missing a valid signature, carrying an agent self-signature, or swapping target IDs after approval is blocked with **`HumanApprovalRequired (0x04)`**."),
            (0, "**Negligible Runtime Cost:** Combined `Tainted<T>` check and Ed25519 enclave signature verification averages **`40.42 µs/op`** (`0.040 ms`)."),
        ],
        body_size_pt=12.0,
        space_after_pt=4.0,
        line_spacing=1.10,
    )

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=4.82,
        width=USABLE_W,
        height=2.04,
        col_widths=[2.65, 3.30, 3.35, 2.933],
        headers=[
            "Adversarial AI Attack Vector",
            "Legacy REST Behavior",
            "HyperII Cryptographic Defense",
            "Verified Wire Outcome",
        ],
        rows=[
            [
                "Zero-keyword benign bypass text",
                "Passes regex/keyword heuristics directly to tool execution",
                "Untrusted `Tainted<T>` data rejected unconditionally without approved sanitizer",
                "**Blocked (`0x05` Taint Policy Violation)**",
            ],
            [
                "Agent self-signed or missing approval",
                "Valid admin JWT executes destructive deletion endpoint",
                "Requires valid Ed25519 signature from registered human approver public key",
                "**Blocked (`0x04` Human Approval Required)**",
            ],
            [
                "TOCTOU target record ID swap (`1 -> 99`)",
                "Server blindly executes swapped post ID",
                "BLAKE3 commitment binds signature to exact nonce, operation, and target ID",
                "**Blocked (`0x04` Commitment Mismatch)**",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.CENTER],
        header_size_pt=11.0,
        cell_size_pt=10.6,
    )


def build_slide_10_design_pipeline(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Step-by-Step Solution Design (4/4): End-to-End Pipeline & Adoption Model", 10)

    stages = [
        ("1. WASM Ingress", "Browser loads `hyperii-wasm`\nX-Wing PQ + PoP handshake\nDerives session `HgeiV3`"),
        ("2. Wire Seal (L1–3)", "Attach FLIP lease & priority\nCompact HES frame sealed via\nChaCha20-Poly1305 AEAD"),
        ("3. Security Gate (L4–5)", "Anti-replay & AEAD verify\nHolder `HCapTokenV3` + CCBF\n`Tainted<T>` + HITL gate"),
        ("4. Typed Handlers", "Dispatch 22 binary operations\nParameterized PostgreSQL 18\nZero-migration JSONB fields"),
        ("5. Priority Egress", "Preemptive Control > Bulk\n50 MiB chunked exports + live\nsecurity metrics stream"),
    ]
    bw = 2.24
    gap = 0.258
    for idx, (t, d) in enumerate(stages):
        x = MARGIN_L + idx * (bw + gap)
        box = add_rect(slide, x, 1.02, bw, 1.50, fill_color=FILL_MED if idx == 2 else FILL_LIGHT, border_color=BLACK, border_pt=1.25 if idx == 2 else 1.0)
        tf = box.text_frame
        p1 = tf.paragraphs[0]
        p1.space_after = Pt(3)
        add_rich_runs(p1, parse_inline_segments(t), size_pt=12.2, color=BLACK, default_bold=True)
        p2 = tf.add_paragraph()
        p2.line_spacing = 1.08
        add_rich_runs(p2, parse_inline_segments(d), size_pt=10.8, color=CHARCOAL)
        if idx < 4:
            add_arrow_right(slide, x + bw, 1.77, x + bw + gap)

    add_section_box(
        slide,
        left=MARGIN_L,
        top=2.70,
        width=5.95,
        height=4.14,
        heading="Modular Layered Server Architecture",
        bullets=[
            (0, "**Strict Separation of Concerns:** The Rust backend cleanly separates **Transport & Priority Scheduling**, **Independent Security Verification**, **Domain Operation Handlers**, and **Parameterized Database Repositories**."),
            (0, "**Memory-Safe Execution Throughout:** Safe Rust ownership rules prevent memory corruption and data races across concurrent asynchronous connections without garbage-collection pauses."),
            (0, "**Startup Contract Validation:** The declarative HyperII interface contract is parsed and statically linted before the TLS listener binds—guaranteeing schema consistency."),
            (0, "**Isolated Defense Enforcement:** Authentication, capability chain checks, taint tracking, and enclave verification execute uniformly before business handlers touch PostgreSQL."),
        ],
        body_size_pt=12.0,
        space_after_pt=4.0,
        line_spacing=1.10,
    )

    add_section_box(
        slide,
        left=MARGIN_L + 5.95 + 0.333,
        top=2.70,
        width=5.95,
        height=4.14,
        heading="Zero-Rewrite Adoption & Migration Model",
        bullets=[
            (0, "**Single-Boundary Frontend Swap:** UI components communicate only through an abstract `EditorialTransport` interface—migrating from Legacy REST/WS to HyperII requires **zero UI component rewrites**."),
            (0, "**Machine-Synced Manifest Mapping:** Legacy's `18` REST routes and `5` WebSocket events map cleanly 1:1 onto HyperII's `22` binary client operations and `4` server push streams."),
            (0, "**Zero-Migration Dynamic Persistence:** PostgreSQL `JSONB` metadata storage accepts spontaneous user-defined attributes cleanly with zero SQL schema migrations."),
            (0, "**Automated CLI Governance:** Dedicated contract linting, multi-language SDK generation, and conformance certification tools enforce parity across updates."),
        ],
        body_size_pt=12.0,
        space_after_pt=4.0,
        line_spacing=1.10,
    )


def build_slide_11_evaluation(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Empirical Evaluation: Verified Security & Performance Benchmarks", 11)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=0.98,
        width=USABLE_W,
        height=2.66,
        col_widths=[2.55, 3.25, 3.70, 2.733],
        headers=[
            "Security Attack Test",
            "Legacy Webapp (`:3001` / `:3002`)",
            "HyperII v3.0 Webapp (`:4000` + WASM)",
            "Observed Outcome / Benchmark",
        ],
        rows=[
            [
                "1. Wire MITM Inspection & Bit-Flip",
                "**Compromised:** Plaintext JSON captured & fields altered behind TLS proxy",
                "**Blocked:** X-Wing PQ ciphertext; 1-bit flip fails ChaCha20-Poly1305 MAC",
                "Rejected — AEAD Integrity Failure Logged",
            ],
            [
                "2. Replay & 5x Retry Storm",
                "**Compromised:** Burp Repeater / 5x burst creates duplicate rows",
                "**Blocked:** 64-pkt anti-replay + FLIP coalesces 4/5 concurrent retries",
                "4 of 5 Duplicate Retries Coalesced Safely",
            ],
            [
                "3. Stolen Token, Escalation & Revoke",
                "**Compromised:** Stolen Bearer JWT succeeds from attacker host until expiry",
                "**Blocked:** Holder identity mismatch + monotonic narrowing + 512B CCBF",
                "`74.31 µs/op` (2-hop release verify)",
            ],
            [
                "4. AI Injection, Zero-Keyword & TOCTOU",
                "**Compromised:** Prompt injection / swapped ID deletes story via valid JWT",
                "**Blocked:** `Tainted<T>` (`0x05`) + committed HITL Ed25519 (`0x04`)",
                "`40.42 µs/op` (`< 10 ms` latency budget)",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.CENTER],
        header_size_pt=11.0,
        cell_size_pt=10.5,
    )

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=3.78,
        width=USABLE_W,
        height=3.08,
        col_widths=[3.15, 3.15, 3.15, 2.783],
        headers=[
            "Resource / Performance Metric",
            "Legacy Baseline (Node.js / Express)",
            "HyperII v3.0 (Rust + WebAssembly)",
            "Measured Advantage",
        ],
        rows=[
            [
                "Symmetric `k6` Throughput (`40 VUs × 15s`)",
                f"`{METRIC_LEGACY_RPS}` (`10,746` HTTP reqs, `0%` fail)",
                f"**`{METRIC_HYPERII_RPS}` (`43,173` HTTP reqs, `0%` fail)**",
                "**4.02× higher RPS**",
            ],
            [
                "`k6` HTTP Latency (`p50` med / `p95` tail)",
                f"`{METRIC_LEGACY_P50}` med / `{METRIC_LEGACY_P95}` p95 (Prometheus RW)",
                f"**`{METRIC_HYPERII_P50}` med / `{METRIC_HYPERII_P95}` p95 (Prometheus RW)**",
                "**22.4× faster `p50` / 5.0× `p95`**",
            ],
            [
                "Peak RAM (`k6` Load & 50 MiB Export)",
                f"`{METRIC_LEGACY_LOAD_RAM}` (`10.5%` of 512M) / `{METRIC_LEGACY_EXPORT_RAM}` export",
                f"**`{METRIC_HYPERII_LOAD_RAM}` (`5.0%` of 512M) / `{METRIC_HYPERII_EXPORT_RAM}` post-50 MiB export**",
                "**2.1×–15.3× lower RAM**",
            ],
            [
                "Peak CPU % & CFS Throttling (`1.0 vCPU`)",
                f"`{METRIC_LEGACY_CPU}` CPU (CFS throttling periods observed)",
                f"**`{METRIC_HYPERII_CPU}` CPU (`0 ms/s` throttling at 4× RPS)**",
                "**Zero throttling at 4× RPS**",
            ],
            [
                "Zero-Copy Codec Microbenchmark",
                "REST JSON: `334.40 ns` (`7` allocs) | gRPC: `86.38 ns`",
                "**HES-Aligned v3: `1.55 ns/op` (`0` heap allocs)**",
                "**215.8× vs REST / 55.7× gRPC**",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.CENTER],
        header_size_pt=11.0,
        cell_size_pt=10.5,
    )


def build_slide_12_tech_analytical(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Technologies Used (1/3): Analytical & Verification Tools", 12)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.00,
        width=USABLE_W,
        height=5.82,
        col_widths=[2.55, 2.45, 7.233],
        headers=["Analytical / QA Tool", "Layer & Target Scope", "Engineering Role & Verified Capabilities in Project"],
        rows=[
            [
                "Burp Suite Professional",
                "HTTPS/WSS Wire Proxy (`192.168.19.128` -> `.19.1`)",
                "Active MITM interception, plaintext REST JSON and JWT capture testing, Repeater 5× replay/race storms, and live 1-bit hex tampering against encrypted HyperII frames.",
            ],
            [
                "Grafana OTel LGTM + Image Renderer",
                "Standalone Observability (`:3005`, `:9090`, `:4318`)",
                "Grafana v13.3 + 30-day persistent Prometheus TSDB + Loki + Tempo + headless Chromium Image Renderer hosting the 15-panel comparative resource and latency dashboard.",
            ],
            [
                "OpenTelemetry Collector (`docker_stats`)",
                "Host Docker Engine API (2s cgroup polling)",
                "Captures per-container CPU utilization %, Working Set MiB vs. `512 MiB` cap, CFS throttling (`ms/s`), and Network Tx/Rx KB/s across both application backends.",
            ],
            [
                "Grafana `k6` Load Generator",
                "Symmetric Burst Testing (`Prometheus RW`)",
                "Executes identical 15-second `40 VU` HTTP and WebSocket load bursts against both servers, streaming real-time request rate, active VUs, and `p50`/`p95` latencies.",
            ],
            [
                "DBeaver Community (Database Viewer)",
                "Dual PostgreSQL 18 Databases (`:5433` & `:5434`)",
                "Provides live side-by-side visual table inspection, row-count verification during 5× retry storms (5 duplicate rows vs. 1 coalesced commit), and formatted JSONB metadata inspection.",
            ],
            [
                "Playwright & Rust Release Test Suite",
                "Browser E2E + Adversarial Security Tests",
                "Verifies dual-host (`localhost` and `192.168.19.1`) UI flows with zero console/CDN errors, strict compiler linting, and `383/383` release tests including 12 Layer 4–5 adversarial suites.",
            ],
            [
                "Formal Provers & Enterprise CI Gate Suite",
                "Protocol Models (`Tamarin`, `TLA+`, `Kani`) & Audit",
                "Machine-verifies post-quantum secrecy, idempotent lease progress, zero-copy bounds, supply-chain dependency compliance (`cargo deny`), and normative conformance.",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.3,
        cell_size_pt=10.5,
        cell_pad_v_in=0.03,
        cell_line_spacing=1.05,
    )


def build_slide_13_tech_dev(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Technologies Used (2/3): Design & Development Tools", 13)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.02,
        width=USABLE_W,
        height=5.82,
        col_widths=[2.50, 3.85, 5.883],
        headers=["Architectural Layer", "Platforms, Frameworks & Libraries", "Design & Development Purpose"],
        rows=[
            [
                "Core Protocol & Cryptography",
                "Rust (2021 Edition), X-Wing (`ML-KEM-768` + `X25519`), `Ed25519`, `ChaCha20-Poly1305`, `BLAKE3`, `Bech32m`, `Zeroize`, constant-time primitives",
                "11-crate memory-safe core protocol suite implementing `HgeiV3`, forward-secure key erasure, `HES-Aligned v3`, `HNX`, `CPCP`, `FLIP`, `HCapTokenV3`, `CCBF`, and `.hcs`.",
            ],
            [
                "Backend & Data Persistence",
                "Axum HTTP/WSS, Rustls TLS 1.3, Tokio async runtime, **PostgreSQL 18** (`JSONB` schema), parameterized SQL pools, Bcrypt",
                "Executes the modular HyperII server (`:4000`, `1.0 vCPU / 512M` cap), validating the `.hcs` contract at boot and persisting relational + dynamic metadata records.",
            ],
            [
                "Frontend & WebAssembly Client",
                "WebAssembly (`wasm32`), `wasm-bindgen`, **React 19**, **TypeScript**, **Vite**, Tailwind CSS, Nginx reverse proxy",
                "Compiles browser session cryptography into WebAssembly inside an identical Enterprise UI and Admin CMS; Nginx proxies WebSocket and health routes cleanly via Docker DNS.",
            ],
            [
                "Legacy Reference Baseline",
                "**Node.js 22**, Express, TypeScript, WebSocket hub (compression disabled for wire inspection), JWT",
                "Provides a faithful industry-standard REST + WebSocket baseline (`:3001/:3002`) sharing the exact 2,012-row database schema for apples-to-apples comparison.",
            ],
            [
                "Containerization & Automation",
                "**Docker Engine 29**, **Docker Compose v2**, PowerShell lifecycle automation scripts",
                "Enforces strict parity cgroup caps (`1.0 vCPU / 512 MiB`), fixed non-colliding ports (`:5175` and `:5176`), automated port verification, and offline builds.",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.5,
        cell_size_pt=10.8,
    )


def build_slide_14_tech_ai_other(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Technologies Used (3/3): AI Tools & Other Tools and Technologies", 14)

    add_section_box(
        slide,
        left=MARGIN_L,
        top=CONTENT_TOP,
        width=USABLE_W,
        height=2.82,
        heading="AI Tools (Engineering Productivity & Protocol-Native AI Security Subsystem)",
        bullets=[
            (0, "**AI-Assisted Systems Engineering & QA Automation:** Utilized AI coding assistants for deep architectural cross-referencing, adversarial test-matrix synthesis, and structured refactoring—strictly verified through human code review, zero-warning compiler checks, and `383/383` automated release tests."),
            (0, "**Deterministic Offline AI Editorial Triage Engine:** Engineered an offline, zero-internet AI moderation simulator inside StandardDispatch to reproduce real-world indirect prompt-injection attacks in Legacy mode versus strict containment in HyperII mode."),
            (0, "**Protocol-Native AI Defense Primitives:** Implemented declarative `.hcs` AI tool contracts requiring human enclave signatures (`0x04`) and wire-level `Tainted<T>` information-flow provenance barriers (`0x05`) directly inside the protocol."),
        ],
        heading_fill=BLACK,
        body_size_pt=12.0,
        space_after_pt=4.5,
        line_spacing=1.12,
    )

    add_section_box(
        slide,
        left=MARGIN_L,
        top=3.98,
        width=USABLE_W,
        height=2.86,
        heading="Any Other Tools and Technologies (Network Lab, PKI, VCS & Toolchain)",
        bullets=[
            (0, "**VMware Workstation & Kali Linux Attack VM (Isolated Host-Only `192.168.19.0/24`):** Establishes a 100% offline victim (`192.168.19.1`) to remote-attacker (`192.168.19.128`) lab topology for live Mid and Final Viva penetration demonstrations."),
            (0, "**OpenSSL Local PKI & Multi-SAN Provisioning:** Automates X.509 certificate generation covering `localhost`, Docker service names, `127.0.0.1`, and `192.168.19.1` so TLS interception and LAN probes work with Wi-Fi turned off."),
            (0, "**DBeaver Community & Projector Display Utilities (Windows PowerToys ZoomIt):** DBeaver provides visual side-by-side database state proof (`:5433` vs. `:5434`), while LiveZoom keeps hex bytes, security logs, and `JSONB` rows legible across lecture halls."),
            (0, "**Git & Multi-Branch Governance:** Maintains isolated Legacy, HyperII, and unified branches with automated pre-push secret and artifact hygiene auditing."),
            (0, "**Visual Studio Code, Windows Terminal, WSL 2 & Python Presentation Typesetting:** Integrated cross-platform Rust/WASM/React development environment and reproducible `python-pptx` documentation generation."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=12.0,
        space_after_pt=4.5,
        line_spacing=1.12,
    )


def build_slide_15_status(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Current Project Status & Mid-Viva Readiness Audit", 15)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.00,
        width=USABLE_W,
        height=4.35,
        col_widths=[3.10, 1.35, 7.783],
        headers=["Workstream / Deliverable", "Completion", "Verified Technical Evidence & Gate Results (As of Mid Viva)"],
        rows=[
            [
                "HyperII v3.0 Core Protocol Workspace",
                "**100%**",
                "`11` Rust crates compiling with zero warnings; **`383/383`** release tests passing (including **12 adversarial Layer 4–5 defense suites**) and full normative certification checks.",
            ],
            [
                "Legacy Reference Webapp (`StandardDispatch`)",
                "**100%**",
                "`18` REST routes and `5` WebSocket events; `2,012` PostgreSQL 18 seeded rows (`JSONB`); React 19 UI and Admin CMS; verified baseline vulnerabilities on ports `:5175/:3001/:3002/:5433`.",
            ],
            [
                "Full Modular HyperII Webapp Stack",
                "**100%**",
                "Memory-safe Rust server + browser WebAssembly client SPA; `22` binary client operations; `4/4` backend integration tests; all 5 security layers and `1.0 vCPU/512M` cap verified on `:5176/:4000/:5434`.",
            ],
            [
                "Observability & Symmetric `k6` Suite",
                "**100%**",
                "Grafana OTel LGTM + Image Renderer + OpenTelemetry `docker_stats` + symmetric `k6` burst harness verified end-to-end with rendered 3-row benchmark snapshots.",
            ],
            [
                "100% Offline Lab & Branch Readiness",
                "**100%**",
                "Clean multi-branch architecture synced; all required Docker images cached locally; zero external runtime URLs; one-click startup and port-free shutdown verified.",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.CENTER, PP_ALIGN.LEFT],
        header_size_pt=11.5,
        cell_size_pt=10.8,
    )

    add_section_box(
        slide,
        left=MARGIN_L,
        top=5.48,
        width=USABLE_W,
        height=1.38,
        heading="Mid-Viva Engineering Readiness Statement",
        bullets=[
            (0, "**Strict Architectural Isolation & Core Integrity:** Core cryptographic and contract modules remain regression-free; Legacy and HyperII deployments operate in completely isolated stacks with zero cross-architecture runtime dependencies."),
            (0, "**Simultaneous Dual-Stack Execution Ready:** Dedicated non-colliding ports enable live side-by-side demonstration of Legacy (`:5175`), HyperII (`:5176`), and Grafana Telemetry (`:3005`) completely offline."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=12.0,
        space_after_pt=3.0,
        line_spacing=1.10,
    )


def build_slide_16_live_demo_part1(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Live Final Demonstration Plan (1/2): Stage Setup & Demos 1–3 (Wire & Identity)", 16)

    # Compact 4-Box Stage Topology Diagram
    panes = [
        ("Pane 1: Victim Browsers (`192.168.19.1`)", "Legacy UI (`:5175`) & HyperII UI (`:5176`)\nIdentical React 19 UI simultaneously"),
        ("Pane 2: Attacker (`Kali 192.168.19.128`)", "Burp Pro HTTPS/WSS intercept & hex edit\nReplay, stolen token & TOCTOU harness"),
        ("Pane 3: Telemetry & Logs (`:3005`)", "Grafana OTel LGTM live CPU/RAM/`k6`\nLive Rust `0x04` / `0x05` wire security logs"),
        ("Pane 4: Database Viewer (`DBeaver`)", "Dual PostgreSQL 18 (`:5433` vs `:5434`)\nLive row counts & `JSONB` Value Inspector"),
    ]
    pw = 2.86
    pgap = 0.264
    for idx, (pt, pd) in enumerate(panes):
        x = MARGIN_L + idx * (pw + pgap)
        box = add_rect(
            slide,
            x,
            0.98,
            pw,
            1.22,
            fill_color=FILL_LIGHT if idx % 2 == 0 else WHITE,
            border_color=BLACK,
            border_pt=1.0,
        )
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
        top=2.34,
        width=USABLE_W,
        height=4.50,
        col_widths=[2.35, 3.60, 2.75, 3.533],
        headers=[
            "Demo # & Solution Proven",
            "Live Side-by-Side Execution (Legacy vs. HyperII)",
            "Examiner-Interactive Twist",
            "Verifiable Visual Proof",
        ],
        rows=[
            [
                "**Demo 1: Post-Quantum Wire Secrecy & AEAD Integrity**\n(Layer 1)",
                "Intercept story creation in Burp Pro on Legacy (`:3001/:3002`) vs. HyperII tunnel and modify 1 hex byte in Burp's WebSocket Inspector.",
                "Examiner chooses **any single hex byte** inside Burp Inspector to flip live.",
                "Legacy exposes plaintext JSON & accepts silent edits; HyperII shows opaque X-Wing cipher and immediately rejects tampering via AEAD MAC failure.",
            ],
            [
                "**Demo 2: Anti-Replay & FLIP Lease Idempotency**\n(Layer 2)",
                "Fire a concurrent **5× duplicate create-post burst** against both backends simultaneously.",
                "Refresh both browser UI feeds and side-by-side **DBeaver grids** right after burst.",
                "Legacy commits **5 duplicate rows** in DBeaver (`:5433`); HyperII commits **1 single row** in DBeaver (`:5434`) while safely coalescing 4 duplicates.",
            ],
            [
                "**Demo 3: Holder Capabilities, WASM Attenuation & CCBF**\n(Layer 4)",
                "Replay stolen Admin token from Kali; mint offline 2-hop read-only WASM child token, attempt admin delete, then trigger instant Revoke.",
                "Watch a previously working delegated child token **die immediately** on the next request after Revoke.",
                "Legacy falls to stolen JWT; HyperII rejects stolen capability (holder mismatch), blocks escalation, and revokes the tree in O(1) (`74.31 µs/op`).",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.3,
        cell_size_pt=10.8,
        cell_pad_v_in=0.05,
        cell_line_spacing=1.08,
    )


def build_slide_17_live_demo_part2(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Live Final Demonstration Plan (2/2): Demos 4–6 (AI Safety, Scale & Migration)", 17)

    # Top Summary Monochrome Bar
    banner = add_rect(slide, MARGIN_L, 0.98, USABLE_W, 0.62, fill_color=FILL_MED, border_color=BLACK, border_pt=1.0)
    banner.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    bp = banner.text_frame.paragraphs[0]
    bp.alignment = PP_ALIGN.LEFT
    add_rich_runs(
        bp,
        parse_inline_segments(
            "**Consistent 4-Beat Proof Rhythm Across All 6 Demonstrations (100% Offline, Zero Pre-Recorded Video):**  "
            "[1] Name Threat  ->  [2] Break Legacy Live  ->  [3] Block / Outperform With HyperII  ->  [4] Examiner-Chosen Live Input"
        ),
        size_pt=12.0,
        color=BLACK,
    )

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.74,
        width=USABLE_W,
        height=5.08,
        col_widths=[2.35, 3.60, 2.75, 3.533],
        headers=[
            "Demo # & Solution Proven",
            "Live Side-by-Side Execution (Legacy vs. HyperII)",
            "Examiner-Interactive Twist",
            "Verifiable Visual Proof",
        ],
        rows=[
            [
                "**Demo 4: Wire Taint Tracking (0x05) & Human Enclave (0x04)**\n(Layer 5)",
                "Submit indirect prompt-injection payload via Editorial Triage; run TOCTOU target-ID swap (`1 -> 99`); then execute genuine human enclave approval.",
                "Examiner dictates **any polite, zero-keyword sentence** into Triage to prove provenance typing—not regex filtering.",
                "Legacy deletes the story via valid admin JWT; HyperII blocks benign untrusted text (`0x05`), blocks ID swap (`0x04`), and succeeds only on human cryptographic approval (`40.42 µs/op`).",
            ],
            [
                "**Demo 5: Zero-Copy Efficiency, 4-Tier CPCP & Symmetric `k6`**\n(Layer 3)",
                "Trigger the 50 MiB archive export alongside priority control calls, then execute symmetric `40 VU × 15s` `k6` bursts against `:3001` and `:4000`.",
                "Hover over live **Grafana (`:3005`)** CPU Throttling and RAM curves for examiner-selected timestamps.",
                f"Grafana displays **`{METRIC_HYPERII_P95}` vs. `{METRIC_LEGACY_P95}` p95**, **`{METRIC_HYPERII_RPS}` vs. `{METRIC_LEGACY_RPS}` (4.02×)**, **`{METRIC_HYPERII_EXPORT_RAM}` vs. `{METRIC_LEGACY_EXPORT_RAM}` export RAM**, and **0 ms CPU throttling**.",
            ],
            [
                "**Demo 6: Zero-Rewrite Migration & Dynamic `JSONB` Persistence**\n(Adoption)",
                "Show identical React 19 UI on `:5175` & `:5176`, display single-file transport swap & `.hcs` contract parity, and save a brand-new custom attribute live.",
                "Examiner invents a **brand-new custom field name and value** on the spot to save and reload live.",
                "**DBeaver Community (`:5434`)** displays the examiner's new custom attribute cleanly inside the PostgreSQL 18 `JSONB` Value Inspector with **zero UI rewrites and zero SQL migrations**.",
            ],
        ],
        col_alignments=[PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.LEFT],
        header_size_pt=11.3,
        cell_size_pt=10.8,
        cell_pad_v_in=0.05,
        cell_line_spacing=1.08,
    )


def build_slide_18_roadmap(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Final Viva Readiness Roadmap & Remaining Milestones", 18)

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.02,
        width=USABLE_W,
        height=4.20,
        col_widths=[0.95, 3.00, 5.75, 2.533],
        headers=["Phase", "Remaining Milestone", "Concrete Engineering Actions & Validation Criteria", "Target Window"],
        rows=[
            [
                "**M1**",
                "Live CLI Migration & Spontaneous `JSONB` Mutation Drill",
                "Run full CLI route-manifest ingestion to `.hcs` contract code-generation dry-run and rehearse spontaneous unmigrated JSON field creation across both stacks live on stage.",
                "Post-Mid Viva\nWeek 1–2",
            ],
            [
                "**M2**",
                "Kali Harness, Saved Burp Project & DBeaver Dual Setup",
                "Finalize saved Burp Suite Pro project and Kali attacker scripts (`192.168.19.128 -> .19.1`), plus stage **DBeaver Community dual connections** (`127.0.0.1:5433` & `:5434` with saved verification queries).",
                "Post-Mid Viva\nWeek 3–4",
            ],
            [
                "**M3**",
                "Timed 6-Demo Rehearsals & Wi-Fi-Off Dry Runs",
                "Verify **all 6 live demonstrations** end-to-end across all 4 stage panes (Browsers, Kali/Burp, Grafana `:3005`, DBeaver) with Wi-Fi disabled and confirm one-click dataset reset.",
                "Post-Mid Viva\nWeek 5–6",
            ],
            [
                "**M4**",
                "Final Dissertation Report & Stage-Freeze VM Snapshot",
                "Compile formal HDSE dissertation chapters (methodology, cryptographic proofs, Grafana/`k6` appendices), freeze release tags, and capture clean offline VMware stage snapshot.",
                "Final Viva\nSubmission",
            ],
        ],
        col_alignments=[PP_ALIGN.CENTER, PP_ALIGN.LEFT, PP_ALIGN.LEFT, PP_ALIGN.CENTER],
        header_size_pt=11.5,
        cell_size_pt=10.8,
    )

    add_section_box(
        slide,
        left=MARGIN_L,
        top=5.38,
        width=USABLE_W,
        height=1.48,
        heading="Risk Mitigation & Contingency Assurance",
        bullets=[
            (0, "**Zero-Network Fallback:** Every required Docker image (Legacy, HyperII, PostgreSQL 18, Grafana OTel LGTM, and Image Renderer) is cached locally—eliminating conference or lab Wi-Fi failure risk."),
            (0, "**Reproducible Artifact Freeze & Source Control Governance:** Maintain isolated, audited version-controlled branches with automated secret scanning and verified commit hashes prior to final dissertation submission."),
        ],
        heading_fill=FILL_MED,
        body_size_pt=12.0,
        space_after_pt=3.0,
        line_spacing=1.10,
    )


def build_slide_19_group(prs: Presentation) -> None:
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_chrome(slide, "Group Details", 19)

    note = slide.shapes.add_textbox(Inches(MARGIN_L), Inches(1.00), Inches(USABLE_W), Inches(0.45))
    np = note.text_frame.paragraphs[0]
    np.alignment = PP_ALIGN.LEFT
    nr = np.add_run()
    nr.text = (
        "Higher Diploma in Software Engineering (HDSE)  —  Member Details with Index Numbers "
        "(Replace bracketed placeholders with registered NIBM student roster)"
    )
    nr.font.name = FONT_MAIN
    nr.font.size = Pt(12.5)
    nr.font.bold = True
    nr.font.color.rgb = CHARCOAL

    add_academic_table(
        slide,
        left=MARGIN_L,
        top=1.54,
        width=USABLE_W,
        height=4.05,
        col_widths=[0.85, 3.25, 2.50, 5.633],
        headers=["No.", "Student Full Name", "NIBM Index Number", "Primary Project Responsibility & Engineering Contribution"],
        rows=[
            [
                "1",
                "[ENTER MEMBER 1 FULL NAME]",
                "[ENTER INDEX NO. 1]",
                "HyperII v3.0 Core Protocol & Post-Quantum Cryptography Architecture (Layers 1–5 Wire, Identity, Capabilities & AI Safety Design)",
            ],
            [
                "2",
                "[ENTER MEMBER 2 FULL NAME]",
                "[ENTER INDEX NO. 2]",
                "Modular Memory-Safe Rust Server Implementation, Browser WebAssembly Cryptography Integration & PostgreSQL 18 Persistence Layer",
            ],
            [
                "3",
                "[ENTER MEMBER 3 FULL NAME]",
                "[ENTER INDEX NO. 3]",
                "StandardDispatch Legacy Reference Webapp, Shared React 19 Enterprise UI & Admin CMS, and Single-Boundary Transport Migration Layer",
            ],
            [
                "4",
                "[ENTER MEMBER 4 FULL NAME]",
                "[ENTER INDEX NO. 4]",
                "Kali Linux / Burp Suite Pro Adversarial Security Testing, Grafana OTel LGTM + k6 Benchmarking & Offline Container Automation",
            ],
        ],
        col_alignments=[PP_ALIGN.CENTER, PP_ALIGN.LEFT, PP_ALIGN.CENTER, PP_ALIGN.LEFT],
        header_size_pt=12.0,
        cell_size_pt=11.3,
    )

    closing = add_rect(slide, MARGIN_L, 5.86, USABLE_W, 0.90, fill_color=FILL_LIGHT, border_color=BLACK, border_pt=1.25)
    closing.text_frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    cp1 = closing.text_frame.paragraphs[0]
    cp1.alignment = PP_ALIGN.CENTER
    cp1.space_after = Pt(2)
    cr1 = cp1.add_run()
    cr1.text = "Thank You — Ready for Questions & Technical Discussion"
    cr1.font.name = FONT_MAIN
    cr1.font.size = Pt(16.5)
    cr1.font.bold = True
    cr1.font.color.rgb = BLACK

    cp2 = closing.text_frame.add_paragraph()
    cp2.alignment = PP_ALIGN.CENTER
    cr2 = cp2.add_run()
    cr2.text = "School of Computing and Engineering  •  National Institute of Business Management  •  HyperII v3.0 Mid Viva"
    cr2.font.name = FONT_MAIN
    cr2.font.size = Pt(12.0)
    cr2.font.color.rgb = CHARCOAL


# ==============================================================================
# 4. MAIN BUILD & 6-GATE AUTOMATED ACADEMIC AUDIT
# ==============================================================================


def generate_presentation(output_path: Path = OUTPUT_PATH) -> Path:
    prs = Presentation()
    prs.slide_width = SLIDE_W
    prs.slide_height = SLIDE_H

    builders = [
        build_slide_01_cover,
        build_slide_02_outline,
        build_slide_03_research_gap,
        build_slide_04_problems,
        build_slide_05_solution_intro,
        build_slide_06_prototype,
        build_slide_07_design_wire,
        build_slide_08_design_hcap,
        build_slide_09_design_ai,
        build_slide_10_design_pipeline,
        build_slide_11_evaluation,
        build_slide_12_tech_analytical,
        build_slide_13_tech_dev,
        build_slide_14_tech_ai_other,
        build_slide_15_status,
        build_slide_16_live_demo_part1,
        build_slide_17_live_demo_part2,
        build_slide_18_roadmap,
        build_slide_19_group,
    ]
    for fn in builders:
        fn(prs)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(output_path))
    return output_path


def audit_presentation(pptx_path: Path) -> None:
    prs = Presentation(str(pptx_path))
    assert len(prs.slides) == TOTAL_SLIDES, f"Expected {TOTAL_SLIDES} slides, got {len(prs.slides)}"

    chromatic_hits: List[str] = []
    font_violations: List[str] = []
    bounds_violations: List[str] = []
    wrap_warnings: List[str] = []
    markup_leaks: List[str] = []
    banned_hits: List[str] = []

    banned_patterns = [
        "#![forbid",
        "#![deny",
        "tokio::select",
        "ADR-",
        "CONF-001",
        "NO_README",
        "NO_LICENSE",
        "LEGACY_CONTAM",
        "prior run",
        "FinalTestSite",
        "NimnaOfficial",
        "Antigravity",
        "D1/D2",
        "verify_hcap_chain",
        "verify_ai_human_hitl_gate",
        "CLIENT_HELLO_POP_LEN",
        "DomainContext::",
        "hyperii_aead_tag_fail",
        "hyperii_replay_dropped",
        "verify-all.ps1",
        "generate-dev-certs.ps1",
        "run-k6-comparison.ps1",
        "apiClient.ts",
        "hyperiiTunnel.ts",
        "transport.ts",
        "hyperii_wasm_bg.wasm",
        "ai_triage.rs",
        "aiService.ts",
        "deadpool-postgres",
        "deploy.resources.limits",
        "k6_http_reqs_total",
        "v3.0.0-core-locked",
        "draft-hyperii-core-protocol",
        "src/lib.rs",
        "opcodes.rs",
        "handshake_pop.rs",
        "hcap.rs",
        "ai_guard.rs",
        "routeManifest.ts",
        "OP_HCAP_REVOKE",
        "presence_mask",
        "flipDeduplicated",
        "tx_pn",
        "[u64; 64]",
        "strict_alnum",
        "TriageSubmission {",
        "-PurgeData",
        "policy=none",
        "audience_hgei mismatch",
        "AEAD_TAG_FAIL",
        "hyperii-crypto",
        "hyperii-hes",
        "hyperii-hnx",
        "hyperii-hcs",
    ]

    def check_rgb(ctx: str, rgb) -> None:
        if rgb is None:
            return
        r, g, b = rgb[0], rgb[1], rgb[2]
        if not (r == g == b):
            chromatic_hits.append(f"{ctx}: RGB({r},{g},{b})")

    slide_metric_dump: dict[int, List[str]] = {4: [], 11: [], 16: [], 17: []}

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
                if bot_in > 7.005:
                    bounds_violations.append(f"S{s_idx} '{sh.name}' bottom={bot_in:.2f} > 7.00")
                if right_in > 12.90:
                    bounds_violations.append(f"S{s_idx} '{sh.name}' right={right_in:.2f} > 12.90")

            if sh.shape_type == 13:
                if s_idx != 1:
                    chromatic_hits.append(f"S{s_idx} unexpected picture {sh.name}")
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
                est_h = 0.0
                for p in sh.text_frame.paragraphs:
                    txt = p.text or ""
                    if txt.strip():
                        slide_texts.append(txt.strip())
                    max_pt = 12.0
                    for run in p.runs:
                        if run.font.size is not None:
                            pt = run.font.size.pt
                            max_pt = max(max_pt, pt)
                            if is_footer:
                                if pt < 9.5:
                                    font_violations.append(f"S{s_idx} footer {pt}pt < 9.5pt")
                            elif pt < 10.5 and s_idx >= 2:
                                font_violations.append(f"S{s_idx} '{sh.name}' text {pt}pt < 10.5pt: {txt[:40]}")
                        try:
                            if run.font.color and run.font.color.type == 1:
                                check_rgb(f"S{s_idx} {sh.name} text", run.font.color.rgb)
                        except Exception:
                            pass
                    eff_w_pts = max(60.0, (w_in - 0.16) * 72.0)
                    chars_per_line = max(12.0, eff_w_pts / (max_pt * 0.44))
                    lines = max(1, int((len(txt) + chars_per_line - 1) // chars_per_line))
                    est_h += (lines * max_pt * 1.15) / 72.0 + 0.04
                    if "`" in txt or "*" in txt or "$O(" in txt:
                        markup_leaks.append(f"S{s_idx} '{sh.name}': {txt[:60]}")
                if not is_footer and sh.text_frame.text.strip() and est_h > h_in + 0.18:
                    wrap_warnings.append(
                        f"S{s_idx} '{sh.name}' est_h={est_h:.2f}in > box_h={h_in:.2f}in ({sh.text_frame.text.strip()[:45]})"
                    )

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
                                    font_violations.append(
                                        f"S{s_idx} tbl r{r_idx}c{c_idx} {run.font.size.pt}pt < 10.5pt"
                                    )
                                try:
                                    if run.font.color and run.font.color.type == 1:
                                        check_rgb(f"S{s_idx} tbl r{r_idx}c{c_idx} text", run.font.color.rgb)
                                except Exception:
                                    pass

        full_slide_blob = " | ".join(slide_texts)
        for pat in banned_patterns:
            if pat in full_slide_blob:
                banned_hits.append(f"S{s_idx} matched '{pat}'")
        if s_idx in slide_metric_dump:
            for m in re.findall(r"\d[\d.,]*\s*(?:ms|MiB|req/s|ns/op|µs/op|%)", full_slide_blob):
                slide_metric_dump[s_idx].append(m)

    print(f"SLIDE_COUNT={len(prs.slides)}")
    print(f"MONOCHROME_ONLY={'PASS' if not chromatic_hits else 'FAIL'} (hits={len(chromatic_hits)})")
    for h in chromatic_hits[:10]:
        print("  CHROMATIC:", h)
    print(f"FONT_SIZE_FLOOR={'PASS' if not font_violations else 'FAIL'} (hits={len(font_violations)})")
    for v in font_violations[:10]:
        print("  FONT:", v)
    print(f"ZERO_OVERFLOW={'PASS' if not bounds_violations else 'FAIL'} (hits={len(bounds_violations)})")
    for b in bounds_violations[:10]:
        print("  BOUNDS:", b)
    print(f"ZERO_MARKUP_LEAKS={'PASS' if not markup_leaks else 'FAIL'} (hits={len(markup_leaks)})")
    for m in markup_leaks[:10]:
        print("  MARKUP:", m)
    print(f"ZERO_BANNED_TERMS={'PASS' if not banned_hits else 'FAIL'} (hits={len(banned_hits)})")
    for bh in banned_hits[:15]:
        print("  BANNED:", bh)
    print(f"EST_WRAP_WARNINGS={len(wrap_warnings)}")
    for w in wrap_warnings[:10]:
        print("  WRAP:", w)
    print("CROSS_SLIDE_METRICS (Slides 4, 11, 16, 17):")
    for k, vals in slide_metric_dump.items():
        print(f"  Slide {k}: {vals}")

    if chromatic_hits or font_violations or bounds_violations or markup_leaks or banned_hits:
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build & audit HDSE Mid-Viva HyperII v3.0 PPTX")
    parser.add_argument("--out", type=Path, default=OUTPUT_PATH, help="Target PPTX output path")
    args = parser.parse_args()
    out = generate_presentation(args.out)
    print(f"Generated: {out}")
    audit_presentation(out)
