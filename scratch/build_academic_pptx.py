#!/usr/bin/env python3
"""
Builds an expanded, deeply detailed, 25-slide academic PowerPoint (.pptx) presentation
for HyperII v3.0 (v3.0.0-FINAL).

Design & Content Standards:
- Pure white background (#FFFFFF) across all 25 slides
- Crisp black text (#000000) interface throughout
- Exhaustive repository-verified details: exact Rust structs, wire layouts,
  equations, 9 BLAKE3 domains, Tamarin/TLA+/Kani theorems, ~220k LOC breakdown,
  7 SDK mechanisms, Stage 299 (SNMU) & Stage 300 (HAMU) internals, and 9 CI gates
- Kept strictly local (never committed/pushed to git)
"""

import os
from PIL import Image as PilImage
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
from pptx.oxml.ns import qn
from pptx.oxml import parse_xml

OUT_PPTX = "HyperII_v3_Academic_Presentation.pptx"

WHITE = RGBColor(255, 255, 255)
BLACK = RGBColor(0, 0, 0)
DARK_GRAY = RGBColor(55, 65, 81)    # #374151 subtle metadata/tags
LIGHT_BG = RGBColor(243, 244, 246)  # #F3F4F6 light gray callout tint
HEADER_BG = RGBColor(229, 231, 235) # #E5E7EB table header tint
BORDER_GRAY = RGBColor(156, 163, 175)

FONT_FAMILY = "Calibri"
TOTAL_SLIDES = 25


def set_slide_white_bg(slide):
    bg = slide.background
    fill = bg.fill
    fill.solid()
    fill.fore_color.rgb = WHITE


def add_line(slide, x1, y1, x2, y2, color=BLACK, width_pt=0.75):
    connector = slide.shapes.add_connector(1, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    connector.line.color.rgb = color
    connector.line.width = Pt(width_pt)
    return connector


def add_academic_chrome(slide, slide_num, section_tag, title):
    set_slide_white_bg(slide)
    tb_tag = slide.shapes.add_textbox(Inches(0.55), Inches(0.20), Inches(12.2), Inches(0.24))
    tf_tag = tb_tag.text_frame
    tf_tag.word_wrap = True
    tf_tag.margin_left = tf_tag.margin_top = tf_tag.margin_right = tf_tag.margin_bottom = 0
    p_tag = tf_tag.paragraphs[0]
    p_tag.text = section_tag.upper()
    p_tag.font.name = FONT_FAMILY
    p_tag.font.size = Pt(9.5)
    p_tag.font.bold = True
    p_tag.font.color.rgb = DARK_GRAY

    tb_title = slide.shapes.add_textbox(Inches(0.55), Inches(0.43), Inches(12.2), Inches(0.52))
    tf_title = tb_title.text_frame
    tf_title.word_wrap = True
    tf_title.margin_left = tf_title.margin_top = tf_title.margin_right = tf_title.margin_bottom = 0
    p_t = tf_title.paragraphs[0]
    p_t.text = title
    p_t.font.name = FONT_FAMILY
    p_t.font.size = Pt(20.5)
    p_t.font.bold = True
    p_t.font.color.rgb = BLACK

    add_line(slide, 0.55, 1.00, 12.78, 1.00, color=BLACK, width_pt=1.2)
    add_line(slide, 0.55, 7.04, 12.78, 7.04, color=BORDER_GRAY, width_pt=0.75)

    tb_fl = slide.shapes.add_textbox(Inches(0.55), Inches(7.10), Inches(9.5), Inches(0.28))
    tf_fl = tb_fl.text_frame
    tf_fl.margin_left = tf_fl.margin_top = tf_fl.margin_right = tf_fl.margin_bottom = 0
    p_fl = tf_fl.paragraphs[0]
    p_fl.text = "HyperII v3.0 (v3.0.0-FINAL)  |  draft-hyperii-core-protocol-03  |  Academic Systems Engineering Review"
    p_fl.font.name = FONT_FAMILY
    p_fl.font.size = Pt(9.5)
    p_fl.font.color.rgb = DARK_GRAY

    tb_fr = slide.shapes.add_textbox(Inches(10.5), Inches(7.10), Inches(2.28), Inches(0.28))
    tf_fr = tb_fr.text_frame
    tf_fr.margin_left = tf_fr.margin_top = tf_fr.margin_right = tf_fr.margin_bottom = 0
    p_fr = tf_fr.paragraphs[0]
    p_fr.alignment = PP_ALIGN.RIGHT
    p_fr.text = f"Slide {slide_num} of {TOTAL_SLIDES}"
    p_fr.font.name = FONT_FAMILY
    p_fr.font.size = Pt(9.5)
    p_fr.font.bold = True
    p_fr.font.color.rgb = BLACK


def add_box(slide, x, y, w, h, title, body_lines, fill_rgb=WHITE, border_rgb=BLACK, border_pt=1.0, title_size=12, body_size=10):
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill_rgb
    shape.line.color.rgb = border_rgb
    shape.line.width = Pt(border_pt)

    tf = shape.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.TOP
    tf.margin_left = Inches(0.13)
    tf.margin_right = Inches(0.13)
    tf.margin_top = Inches(0.09)
    tf.margin_bottom = Inches(0.07)

    p0 = tf.paragraphs[0]
    p0.text = title
    p0.font.name = FONT_FAMILY
    p0.font.size = Pt(title_size)
    p0.font.bold = True
    p0.font.color.rgb = BLACK
    p0.space_after = Pt(3.5)

    for line in body_lines:
        p = tf.add_paragraph()
        p.text = line
        p.font.name = FONT_FAMILY
        p.font.size = Pt(body_size)
        p.font.color.rgb = BLACK
        p.space_after = Pt(2.5)
    return shape


def add_bullets(slide, x, y, w, h, items, font_size=11, space_after=5):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    for idx, (lead, rest) in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.space_after = Pt(space_after)
        r1 = p.add_run()
        r1.text = f"•  {lead}: " if lead else "•  "
        r1.font.name = FONT_FAMILY
        r1.font.size = Pt(font_size)
        r1.font.bold = True
        r1.font.color.rgb = BLACK

        r2 = p.add_run()
        r2.text = rest
        r2.font.name = FONT_FAMILY
        r2.font.size = Pt(font_size)
        r2.font.bold = False
        r2.font.color.rgb = BLACK
    return tb


def set_cell_border(cell, border_color="000000", border_width="6350"):
    tcPr = cell._tc.get_or_add_tcPr()
    for edge in ("lnL", "lnR", "lnT", "lnB"):
        el = tcPr.find(qn(f"a:{edge}"))
        if el is not None:
            tcPr.remove(el)
        ln = parse_xml(
            f'<a:{edge} xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" w="{border_width}" cap="flat" cmpd="sng" algn="ctr">'
            f'<a:solidFill><a:srgbClr val="{border_color}"/></a:solidFill>'
            f'</a:{edge}>'
        )
        tcPr.append(ln)


def add_academic_table(slide, x, y, w, h, col_widths, headers, rows, font_size=9.2, header_size=9.8):
    table_shape = slide.shapes.add_table(len(rows) + 1, len(headers), Inches(x), Inches(y), Inches(w), Inches(h))
    table = table_shape.table
    for ci, cw in enumerate(col_widths):
        table.columns[ci].width = Inches(cw)

    for ci, htxt in enumerate(headers):
        cell = table.cell(0, ci)
        cell.fill.solid()
        cell.fill.fore_color.rgb = HEADER_BG
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        set_cell_border(cell, "000000", "9525")
        p = cell.text_frame.paragraphs[0]
        p.text = htxt
        p.font.name = FONT_FAMILY
        p.font.size = Pt(header_size)
        p.font.bold = True
        p.font.color.rgb = BLACK

    for ri, row in enumerate(rows):
        row_bg = WHITE if ri % 2 == 0 else LIGHT_BG
        for ci, val in enumerate(row):
            cell = table.cell(ri + 1, ci)
            cell.fill.solid()
            cell.fill.fore_color.rgb = row_bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            set_cell_border(cell, "9CA3AF", "6350")
            p = cell.text_frame.paragraphs[0]
            p.text = val
            p.font.name = FONT_FAMILY
            p.font.size = Pt(font_size)
            p.font.bold = (ci == 0)
            p.font.color.rgb = BLACK
    return table_shape


def add_centered_picture(slide, img_path, top_in, max_h_in, max_w_in=12.23):
    with PilImage.open(img_path) as im:
        ratio = im.width / im.height
    w_in = max_h_in * ratio
    h_in = max_h_in
    if w_in > max_w_in:
        w_in = max_w_in
        h_in = w_in / ratio
    left_in = (13.333 - w_in) / 2.0
    return slide.shapes.add_picture(img_path, Inches(left_in), Inches(top_in), width=Inches(w_in), height=Inches(h_in))


def build_presentation():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # =========================================================================
    # SLIDE 1: ACADEMIC COVER SLIDE
    # =========================================================================
    s1 = prs.slides.add_slide(blank)
    set_slide_white_bg(s1)
    add_line(s1, 0.6, 0.72, 12.73, 0.72, color=BLACK, width_pt=2.5)
    add_line(s1, 0.6, 6.78, 12.73, 6.78, color=BLACK, width_pt=1.5)

    tb = s1.shapes.add_textbox(Inches(0.7), Inches(1.00), Inches(11.9), Inches(0.35))
    p = tb.text_frame.paragraphs[0]
    p.text = "IETF STANDARDS TRACK RESEARCH  |  `draft-hyperii-core-protocol-03`  |  SYSTEMS ARCHITECTURE REVIEW"
    p.font.name = FONT_FAMILY
    p.font.size = Pt(11)
    p.font.bold = True
    p.font.color.rgb = DARK_GRAY

    tb = s1.shapes.add_textbox(Inches(0.7), Inches(1.48), Inches(11.9), Inches(1.55))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = "HyperII v3.0 (`v3.0.0-FINAL`): Unified Identity-First, Post-Quantum, Zero-Copy Communication Architecture"
    p.font.name = FONT_FAMILY
    p.font.size = Pt(30)
    p.font.bold = True
    p.font.color.rgb = BLACK

    tb = s1.shapes.add_textbox(Inches(0.7), Inches(3.15), Inches(11.9), Inches(0.85))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = "Exhaustive Technical Evaluation: Macro-Engineering Crises Solved, 8-Paradigm API Unification, Formal Verification (Tamarin / TLA+ / Kani), 300-Stage Substrate Implementation, Empirical Benchmarks, and Future Hardware Horizons"
    p.font.name = FONT_FAMILY
    p.font.size = Pt(14)
    p.font.color.rgb = DARK_GRAY

    cover_kpis = [
        ("300 / 300 STAGES", "141 Phases Completed\n531 Normative ADRs\n(100% Software Core)"),
        ("282 / 282 GATES", "CONF-001 .. CONF-282\nIETF Protocol Certification\n(9-Bit Conformance Era)"),
        ("1,941 / 1,941 TESTS", "~220,000 LOC Rust Core\n0 Failures, 0 Ignored\n9/9 Enterprise CI Gates"),
        ("1.55 ns / 0 ALLOCS", "2.45M req/s/core (EPYC)\n119x Faster than gRPC\nCNSA 2.0 (X-Wing KEM)"),
    ]
    for idx, (k_t, k_b) in enumerate(cover_kpis):
        add_box(s1, 0.7 + idx * 3.05, 4.40, 2.85, 1.55, k_t, [k_b],
                fill_rgb=LIGHT_BG, border_rgb=BLACK, border_pt=1.2, title_size=13.5, body_size=10.2)

    tb = s1.shapes.add_textbox(Inches(0.7), Inches(6.28), Inches(11.9), Inches(0.38))
    p = tb.text_frame.paragraphs[0]
    p.text = "Milestone: Phase 141 — The 300-Stage Milestone (Stage 299 SNMU & Stage 300 HAMU)   |   Memory Safety: #![forbid(unsafe_code)]   |   November 2026"
    p.font.name = FONT_FAMILY
    p.font.size = Pt(10.2)
    p.font.bold = True
    p.font.color.rgb = BLACK

    # =========================================================================
    # SLIDE 2: PRESENTATION AGENDA & STUDY SCOPE
    # =========================================================================
    s2 = prs.slides.add_slide(blank)
    add_academic_chrome(s2, 2, "00. Executive Structure", "Detailed Academic Study Outline (25 Slides Across 10 Sections)")

    left_toc = [
        ("1. Introduction & Mechanical Sympathy (Slide 3)", "Formal protocol thesis, Sans-IO state machines (&[u8] -> &mut [u8]), 64-byte cache-line padding, and O(N) -> O(1) slice borrowing."),
        ("2. Problems & Solvings (Slides 4–5)", "Quantifying the 5-Daemon Hybrid API Tax, 35% CPU JSON energy waste, HNDL quantum attacks, BGP/CA cartels, LLM prompt injection, and CGNAT failures."),
        ("3. Core Architectural Features (Slides 6–8)", "256-bit HGEI v3, full 9-Domain ASCII separation registry, X-Wing KEM, Tree-KES 15m ratchet, HES poly-modal layouts, Monotonic Arena formula, 16B HNX header, 4-Pool CPCP, and 1 KiB DRR."),
        ("4. Comparison vs. 8 API Paradigms & Benchmarks (Slides 9–11)", "Exhaustive head-to-head comparison against REST, GraphQL, gRPC, SOAP, WebSocket, Webhooks, MCP, and A2A + empirical AMD EPYC 9654 measurements."),
    ]
    right_toc = [
        ("5. System Architecture & Lifecycle (Slides 12–14)", "10-Tier architecture blueprint (Tiers 1–10), AF_XDP UMEM bypass, GP-GFR non-planar routing, EdgeBloomTrail, BLE PAwR, and 10-step request journey."),
        ("6. Complete Stack & Formal Verification (Slides 15–16)", "All 11 Rust crates (~220k LOC, 4-tier acyclic DAG), 7 zero-copy foreign SDKs, Tamarin/TLA+/Kani theorems, and Distroless OCI/K8s/OTel pipelines."),
        ("7. Full Scope & Progress Built One-by-One (Slides 17–21)", "300 stages, 141 phases, 531 ADRs, Eras 1–7 step-by-step (including Stage 299 SNMU & Stage 300 HAMU wire specs), and 8 proven mathematical laws."),
        ("8. Next Horizons, CI Gates & Final Status (Slides 22–25)", "Phases 142–155 FPGA SmartNICs, Phases 156–170 LEO CubeSat trials, IETF RFC track, 9 Enterprise CI Gates, status dashboard, and conclusions."),
    ]
    add_box(s2, 0.55, 1.22, 5.95, 5.60, "Part I: Foundations, Paradigms & Core Mechanics", [], fill_rgb=WHITE, border_rgb=BLACK)
    add_bullets(s2, 0.72, 1.70, 5.65, 4.95, left_toc, font_size=10.8, space_after=11)

    add_box(s2, 6.83, 1.22, 5.95, 5.60, "Part II: Stack, Verification, Progress & Future Trajectory", [], fill_rgb=WHITE, border_rgb=BLACK)
    add_bullets(s2, 7.00, 1.70, 5.65, 4.95, right_toc, font_size=10.8, space_after=11)

    # =========================================================================
    # SLIDE 3: INTRODUCTION & MECHANICAL SYMPATHY
    # =========================================================================
    s3 = prs.slides.add_slide(blank)
    add_academic_chrome(s3, 3, "01. Introduction", "Introduction: Formal Definition & The Mechanical Sympathy Principle")

    add_box(s3, 0.55, 1.15, 12.23, 0.95,
            "Normative System Thesis (draft-hyperii-core-protocol-03)",
            ["HyperII v3.0 replaces request/response RPC, reactive state watching, bounded-DAG pipelining, streaming, CRDT state convergence, and hardware-gated AI tool execution with a single transport-agnostic, identity-first, Sans-IO protocol stack."],
            fill_rgb=LIGHT_BG, border_rgb=BLACK, border_pt=1.5, title_size=12, body_size=10.5)

    add_bullets(s3, 0.55, 2.28, 7.55, 4.55, [
        ("64-Byte Cache-Line Alignment", "Hot-path control structs use #[repr(align(64))] padding to eliminate CPU cache-line splits and cross-core false sharing under 2.45M req/s multi-core load."),
        ("Pure Sans-IO State Machines", "All core protocol crates (crypto, hes, hnx, hcs, hds-hnr) are decoupled from OS sockets and async executors; transitions consume &[u8] and emit &mut [u8] with 0 heap allocations."),
        ("Linear O(N) Scan -> O(1) Borrow", "Receivers perform one linear bounds check (HesArenaVerifier), then expose &'a [u8] field slices in ~1.55 ns with zero recursion and zero memory copies."),
        ("Monotonic Lease & Replay Fencing", "Split-brain leadership and duplicate webhook retries are mathematically blocked via strictly increasing epoch counters (T_{i+1} > T_i) enforced in FlipGatekeeper."),
        ("Zero-Unsafe Protocol Guarantee", "rustc compiler enforces #![forbid(unsafe_code)] on 9 core crates; isolated unsafe boundaries exist strictly in hyperii-ffi (C-ABI) and hyperii-xdp (AF_XDP syscalls)."),
    ], font_size=10.8, space_after=7)

    add_box(s3, 8.35, 2.28, 4.43, 4.55, "Architectural Targets & Metrics", [
        "•  Identity Root: 256-bit HGEI (hgei1...)",
        "•  PQ Handshake: 1-RTT X-Wing (ML-KEM-768+X25519)",
        "•  Dual Auth: ML-DSA-65 + Ed25519ph",
        "•  View Init / Field Read: ~3.4 ns / 1.55 ns",
        "•  Header + Tag Overhead: 16 B + 16 B = 32 B",
        "•  Single-Core Throughput: 2,450,000 req/s",
        "•  Tail Latency (p99.9): 0.24 ms",
        "•  Kernel Bypass Driver: 100 Mpps AF_XDP UMEM",
        "•  Test Suite: 1,941 / 1,941 Passing (282 Gates)",
    ], fill_rgb=LIGHT_BG, border_rgb=BLACK, title_size=12.5, body_size=10.2)

    # =========================================================================
    # SLIDE 4: PROBLEMS & SOLVINGS (PART I)
    # =========================================================================
    s4 = prs.slides.add_slide(blank)
    add_academic_chrome(s4, 4, "02. Problems & Solvings (Part I)", "Problems & Solvings: The 5-Daemon API Tax & Serialization Crisis")

    add_box(s4, 0.55, 1.15, 5.95, 2.15, "Crisis 1: Multi-Daemon Sprawl & Security Stripping", [
        "• Enterprises run 5 disconnected daemons (REST/JSON, gRPC/Envoy, GraphQL, WebSocket, Kafka/MCP) to serve a single application domain.",
        "• Each proxy boundary performs full Decode() -> Re-Encode() cycles, multiplies memory allocations (14–38 per msg), causes schema drift across 5 IDLs, and strips fine-grained identity/capability tokens.",
        "• HyperII Solution: Unified .hcs contract language + 5 orthogonal verbs + 1 binary framing stack."
    ], fill_rgb=WHITE, border_rgb=BLACK, title_size=11.8, body_size=9.8)

    add_box(s4, 6.75, 1.15, 6.03, 2.15, "Crisis 2: Global Energy & CPU Serialization Waste", [
        "• Parsing UTF-8 JSON strings or traversing nested recursive GraphQL ASTs consumes up to 35% of server CPU energy globally while stalling garbage collectors.",
        "• Protobuf reduces wire size but still forces heap-allocated struct hydration (~185 ns, 4 allocs/msg).",
        "• HyperII Solution: HES-Aligned direct memory-mapped views (1.55 ns field access, 0 heap allocs, 7.2x higher single-core throughput)."
    ], fill_rgb=LIGHT_BG, border_rgb=BLACK, title_size=11.8, body_size=9.8)

    add_centered_picture(s4, "scratch/fig1_tax_vs_hyperii.png", 3.42, 3.45)

    # =========================================================================
    # SLIDE 5: PROBLEMS & SOLVINGS (PART II)
    # =========================================================================
    s5 = prs.slides.add_slide(blank)
    add_academic_chrome(s5, 5, "02. Problems & Solvings (Part II)", "Problems & Solvings: Quantum Cliff, WebPKI, AI Taint & NATs")

    p_rows = [
        ["Crisis 3:\nPost-Quantum Cliff\n(CRQC & HNDL)",
         "Nation-state adversaries store RSA/ECDH/ECDSA ciphertext today for future decryption via Cryptanalytically Relevant Quantum Computers; RAM dumps expose past keys.",
         "1-RTT MAHE handshake using X-Wing KEM (ML-KEM-768 + X25519) + ML-DSA-65/Ed25519ph dual auth + Tree-KES binary ratchets zeroizing past seeds every 15 minutes (ADR-003, ADR-004)."],
        ["Crisis 4:\nCentralized WebPKI &\nDNS Cartels",
         "TLS and DNS rely on 100+ trusted root CAs and hierarchical registrars vulnerable to BGP prefix hijacks, registrar seizures, and rogue certificate issuance.",
         "Pure 256-bit (32B) Self-Certifying HGEI v3 identity derived via BLAKE3_DeriveKey over inception public keys (Bech32m hgei1...) + Kademlia DHT resolution (ADR-002)."],
        ["Crisis 5:\nAI Agent Prompt\nInjection Crisis",
         "Autonomous LLM agents reading poisoned documents or web scrapes via MCP/SSE get tricked into executing privileged mutations (DB writes, wire transfers).",
         "Compiler/wire-enforced Tainted<T> provenance tracking blocks untrusted values from reaching privileged ACT endpoints without FIDO2/WebAuthn HITL hardware enclave signatures (ADR-014)."],
        ["Crisis 6:\nAsymmetric CGNATs\n& Pre-Alloc DoS",
         "HTTP/2 breaks across symmetric carrier NATs and BLE/satellite meshes; unverified large PQ handshake flights allow trivial server RAM exhaustion DoS.",
         "RFC 5780 9-state probing -> 4-tier traversal + 256B Sphinx blind relays; large handshake flights sliced into 1 KiB chunks verified by 64B Bao Merkle proofs BEFORE buffer allocation (ADR-301, ADR-307)."],
    ]
    add_academic_table(s5, 0.55, 1.20, 12.23, 5.65, [2.3, 4.35, 5.58],
                       ["Systemic Threat Vector", "Root Cause & Real-World Failure Mode", "HyperII v3.0 Deterministic Architectural Solution"],
                       p_rows, font_size=9.8, header_size=10.5)

    # =========================================================================
    # SLIDE 6: CORE FEATURES (PART I — CRYPTO & 9-DOMAIN REGISTRY)
    # =========================================================================
    s6 = prs.slides.add_slide(blank)
    add_academic_chrome(s6, 6, "03. Core Features (Part I)", "Core Security Features: HGEI, X-Wing, Tree-KES & 9-Domain Registry")

    add_box(s6, 0.55, 1.15, 5.50, 5.70, "Cryptographic Trust & Forward Secrecy", [
        "• Self-Certifying HGEI v3 (ADR-002): BLAKE3_DeriveKey('hyperii.hgei.v3.genesis.id', Inception_PK) -> pure 32-byte digest, Bech32m hgei1... (built-in BCH error checking).",
        "• 1-RTT MAHE + Bao Pre-Allocation Proofs: Large ML-KEM-768 public keys (1,184 B) split into 1 KiB slices with 64 B Bao Merkle inclusion proofs validated prior to heap/slab allocation; strict 3x anti-amplification cap.",
        "• Tree-KES 15-Minute Forward Secrecy (ADR-004): Pre-committed binary Merkle key tree; advancing E_i -> E_{i+1} immediately calls zeroize() on past leaf seeds.",
        "• ACPI VM-Generation-ID Guard (ADR-303): Detects hypervisor VM snapshot rollbacks on resume, jumping the epoch counter and injecting fresh CSPRNG entropy to prevent AEAD nonce reuse.",
        "• Attenuated HCAP & CCBF Revocation: HCapTokenV3 supports offline narrowing (verbs, URI prefix, TTL, caller HGEI); revocations propagate via zero-false-negative Cascading Counting Bloom Filters."
    ], fill_rgb=LIGHT_BG, border_rgb=BLACK, title_size=11.5, body_size=9.8)

    dom_rows = [
        ["HrsOpReceipt", "HYPERII-V3-HRS-OP-RECEIPT-V1", "ML-DSA-65 + Ed25519ph non-repudiable receipts"],
        ["HgeiDerivation", "HYPERII-V3-HGEI-INCEPTION-V1", "32B self-certifying node identity inception"],
        ["HnxSessionKdf", "HYPERII-V3-HNX-SESSION-KDF-V1", "Per-epoch ChaCha20-Poly1305 AEAD keys"],
        ["HCacheBlindKey", "HYPERII-V3-HCACHE-BLIND-KEY-V1", "Zero-trust blind edge CDN cache indexes"],
        ["HCapTokenMac", "HYPERII-V3-HCAP-TOKEN-MAC-V1", "Offline monotonic capability token attestation"],
        ["TreeKesRatchet", "HYPERII-V3-TREE-KES-RATCHET-V1", "15-minute forward-secure leaf ratchet"],
        ["KelEventDigest", "HYPERII-V3-KEL-EVENT-DIGEST-V1", "Key Event Log checkpoint Merkle hashes"],
        ["BadpDagProof", "HYPERII-V3-BADP-DAG-PROOF-V1", "Bounded-DAG pipeline integrity proofs"],
        ["HitlEnclave", "HYPERII-V3-HITL-ENCLAVE-V1", "FIDO2 / WebAuthn hardware co-signing"],
    ]
    add_academic_table(s6, 6.25, 1.15, 6.53, 5.70, [1.50, 2.75, 2.28],
                       ["Context Tag", "Immutable ASCII KDF Context", "Cryptographic Isolation Purpose"],
                       dom_rows, font_size=8.8, header_size=9.5)

    # =========================================================================
    # SLIDE 7: CORE FEATURES (PART II — HES WIRE CODEC & HCS CONTRACT ENGINE)
    # =========================================================================
    s7 = prs.slides.add_slide(blank)
    add_academic_chrome(s7, 7, "03. Core Features (Part II)", "Core Wire & Contract Features: HES v3, Monotonic Arena & BADP DAG")

    hes_rows = [
        ["HES-Compact", "IoT / BLE / Satellite", "Byte-packed + 64b Mask", "O(1) bitmask projection; zigzag LEB128 varints; absent optional fields = 0 B."],
        ["HES-Aligned", "RPC / Microservices / FFI", "8-Byte (64-bit) Word", "Little-endian aligned + (rel_offset: u32, byte_len: u32); ~1.55 ns/field, ~3.4 ns view init."],
        ["HES-Columnar", "AI/ML Tensors / OLAP", "64-Byte Cache Line", "Struct-of-Arrays (SoA) offset % 64 == 0 for zero-copy AVX-512 / NEON / GPU DMA."],
    ]
    add_academic_table(s7, 0.55, 1.15, 12.23, 1.95, [1.75, 2.25, 2.35, 5.88],
                       ["Wire Mode", "Target Substrate", "Memory Alignment", "Zero-Copy Serialization & Access Mechanics"],
                       hes_rows, font_size=9.5, header_size=10)

    add_box(s7, 0.55, 3.28, 5.95, 3.55, "Monotonic Arena Verifier & BADP Pipeline", [
        "• Monotonic Arena Safety Formula (HesArenaVerifier, O(N) scan):",
        "    aligned_cursor = align_up(cursor_old, 8)",
        "    cursor_new     = checked_add(aligned_cursor, field_len)",
        "    require: cursor_new <= buffer_len  (zero cyclic pointers / overflows)",
        "• 5 Orthogonal Verbs (.hcs ISO/IEC 14977 EBNF): GET (idempotent, HCache), ACT (fenced mutation, HrsOpReceipt), FLOW (CPCP stream), SIGNAL (NAT pub/sub), SYNC (HLC CRDT delta).",
        "• BADP 1-RTT Promise Pipelining: Chains up to 8 slots in 1 RTT via PromiseRef(src_slot, field_tag) where 0 <= src_slot < cur_slot < 8 (O(1) acyclic proof)."
    ], fill_rgb=LIGHT_BG, border_rgb=BLACK, title_size=11.5, body_size=9.8)

    add_box(s7, 6.75, 3.28, 6.03, 3.55, "Tainted<T> Firewall & FIDO2 HITL Hardware Gate", [
        "• Indirect Prompt-Injection Defense (ADR-014): Every payload originating from an LLM completion, external HTTP scrape, or untrusted MCP tool is wrapped in type Tainted<T> with a wire-level provenance bit.",
        "• Compile-Time Rejection: Generated Rust and foreign SDK bindings refuse to pass Tainted<T> into sensitive ACT mutations without deterministic schema sanitization.",
        "• FIDO2 Hardware Co-Signing (requires_hitl):",
        "    1. Server computes canonical HES digest of exact pending ACT payload.",
        "    2. Operator approves summary via WebAuthn key bound to HitlEnclave context.",
        "    3. Server verifies hardware attestation before releasing mutation."
    ], fill_rgb=WHITE, border_rgb=BLACK, title_size=11.5, body_size=9.8)

    # =========================================================================
    # SLIDE 8: CORE FEATURES (PART III — HNX TRANSPORT, CPCP & HCACHE)
    # =========================================================================
    s8 = prs.slides.add_slide(blank)
    add_academic_chrome(s8, 8, "03. Core Features (Part III)", "Core Transport Mechanics: 16B HNX v3 Header, CPCP, DRR & HCache")

    add_centered_picture(s8, "scratch/fig8_hnx_header_cpcp.png", 1.12, 3.55)

    add_box(s8, 0.55, 4.82, 5.95, 2.02, "Dual-Clock Envelope (HLC) & FLIP Lease Fencing", [
        "• Hybrid Logical Clock (DualClockEnvelope): Combines 48-bit physical UTC milliseconds (bounded NTP drift <= 500 ms) + 16-bit monotonic causal counter—preserving strict causal partial ordering without atomic GPS clocks.",
        "• FLIP Monotonic Fencing (FlipGatekeeper): Rejects zombie duplicate writes from partitioned retries via strictly monotonic generation tokens (ADR-310)."
    ], fill_rgb=LIGHT_BG, border_rgb=BLACK, title_size=11.2, body_size=9.5)

    add_box(s8, 6.75, 4.82, 6.03, 2.02, "Zero-Trust Blind Edge Caching (`HCache`, ADR-012)", [
        "• Clients derive a blind cache index: BLAKE3_DeriveKey('HYPERII-V3-HCACHE-BLIND-KEY-V1', Resource_URI || Epoch || Policy_Salt).",
        "• Origin servers attach a signed HCacheManifest (TTL & generation). Untrusted CDNs serve Bao-verified ChaCha20-Poly1305 ciphertext in O(1) without ever holding decryption keys."
    ], fill_rgb=WHITE, border_rgb=BLACK, title_size=11.2, body_size=9.5)

    # =========================================================================
    # SLIDE 9: COMPARISON WITH 8 API ARCHITECTURES (MATRIX I: 1-4)
    # =========================================================================
    s9 = prs.slides.add_slide(blank)
    add_academic_chrome(s9, 9, "04. Paradigm Comparison (Part I)", "Why HyperII? Deep Comparison vs. Legacy API Architectures (1–4)")

    rows_m1 = [
        ["1. REST / OpenAPI\n(1999–2000)\nHTTP/1.1 + Text JSON",
         "• 1,420 ns JSON text parse + 14 heap allocs/msg.\n• Over-fetching fixed payloads; 240B HTTP headers.\n• Requires TLS termination at untrusted CDNs for caching.",
         "• Native GET / ACT verbs with binary HES views (1.55 ns, 0 allocs).\n• HCacheManifest enables signed blind CDN edge caching without plaintext exposure.",
         "ADR-012\nADR-315"],
        ["2. GraphQL\n(2015)\nApollo / JSON AST",
         "• Recursive AST query parsing DoS vulnerabilities.\n• N+1 backend resolver query waterfalls.\n• Breaks standard HTTP CDN caching via POST queries.",
         "• O(1) 64-bit Bitmask Field Projection (selection_bitmask on HES-Compact) with zero AST parsing.\n• BADP 1-RTT Acyclic Promise Pipelining (max 8 slots).",
         "ADR-009\nADR-318"],
        ["3. gRPC / Protobuf\n(2015)\nHTTP/2 Binary RPC",
         "• Requires Decode() heap allocation (185 ns, 4 allocs).\n• 48B HTTP/2 framing; breaks in browsers w/o Envoy proxy.\n• Fails over symmetric NATs, BLE meshes & DTN links.",
         "• 16B HnxShortHeaderV3 (32B total AEAD) + HES-Aligned zero-copy O(1) views (119x faster).\n• Native Wasm in browsers + RFC 5780 P2P NAT matrix.",
         "ADR-005\nADR-315"],
        ["4. SOAP / WS-Security\n(1998)\nXML & C14N Envelopes",
         "• Massive 10x XML wire bloat.\n• Slow XML-C14N canonicalization overhead for cryptographic non-repudiation audit receipts.",
         "• HES-Deterministic bijective binary encoding.\n• Non-repudiable ML-DSA-65 + Ed25519ph HrsOpReceipt + FLIP lease fencing.",
         "ADR-304\nADR-310"],
    ]
    add_academic_table(s9, 0.55, 1.18, 12.23, 5.65, [2.15, 4.35, 4.78, 0.95],
                       ["Legacy Paradigm", "Technical Bottlenecks & Security Deficits", "HyperII v3.0 Exact Protocol Replacement", "ADR Ref"],
                       rows_m1, font_size=9.5, header_size=10.2)

    # =========================================================================
    # SLIDE 10: COMPARISON WITH 8 API ARCHITECTURES (MATRIX II: 5-8)
    # =========================================================================
    s10 = prs.slides.add_slide(blank)
    add_academic_chrome(s10, 10, "04. Paradigm Comparison (Part II)", "Why HyperII? Deep Comparison vs. Legacy API Architectures (5–8)")

    rows_m2 = [
        ["5. WebSocket\n(2011)\nRFC 6455 over TCP",
         "• Severe TCP Head-of-Line (HoL) blocking.\n• Bulk transfers starve keep-alives & realtime frames.\n• Zero schema type-safety or native credit isolation.",
         "• 4-Pool CPCP non-starving flow pools (P0 Control .. P3 Bulk).\n• 1 KiB Deficit Round-Robin (DRR) preemption within < 1 us.",
         "ADR-308\nADR-311"],
        ["6. Webhooks / Kafka\n(2007+)\nHTTP Callbacks / Brokers",
         "• Requires exposed public callback DNS/IP URLs behind NATs.\n• Un-fenced retry storms cause double-charging mutations.",
         "• NAT-traversing SIGNAL pub/sub over RFC 5780 probes.\n• FlipGatekeeper monotonic fence tokens reject zombie retries.",
         "ADR-307\nADR-310"],
        ["7. MCP (AI Tools)\n(2024)\nJSON-RPC over SSE",
         "• Stateful plaintext JSON-RPC with high parsing latency.\n• Zero wire-level prompt-injection provenance tracking.",
         "• Compiler/wire Tainted<T> type firewall + FIDO2/WebAuthn HITL enclave co-signatures for privileged ACT mutations.",
         "ADR-014"],
        ["8. A2A (Agents)\n(2025)\nMulti-Agent PKI",
         "• Tied to centralized DNS/CA certificates.\n• Coarse OAuth bearer tokens cannot be narrowed offline.",
         "• 256-bit HgeiV3 + offline monotonic HCapTokenV3 attenuation + O(1) CCBF real-time revocation.",
         "ADR-002\nADR-319"],
    ]
    add_academic_table(s10, 0.55, 1.18, 12.23, 4.75, [2.15, 4.35, 4.78, 0.95],
                       ["Legacy Paradigm", "Technical Bottlenecks & Security Deficits", "HyperII v3.0 Exact Protocol Replacement", "ADR Ref"],
                       rows_m2, font_size=9.5, header_size=10.2)

    add_box(s10, 0.55, 6.08, 12.23, 0.78, "Unification Verdict:",
            ["Replacing 8 disparate protocols with 5 HCS verbs over HNX + HES collapses multi-daemon proxy latency, restores end-to-end post-quantum identity, and yields machine-verified safety proofs."],
            fill_rgb=LIGHT_BG, border_rgb=BLACK, title_size=10.5, body_size=10)

    # =========================================================================
    # SLIDE 11: EMPIRICAL MICRO-BENCHMARKS
    # =========================================================================
    s11 = prs.slides.add_slide(blank)
    add_academic_chrome(s11, 11, "04. Quantitative Evaluation", "Empirical Benchmarks: HyperII v3.0 vs. REST, GraphQL & gRPC")

    tb_sub = s11.shapes.add_textbox(Inches(0.55), Inches(1.08), Inches(12.2), Inches(0.28))
    p = tb_sub.text_frame.paragraphs[0]
    p.text = "Reproducible Single-Core Harness (`hyperii bench-compare`): AMD EPYC 9654 (64 Cores, 2.4 GHz, 128 GB RAM, Linux 6.8)"
    p.font.name = FONT_FAMILY
    p.font.size = Pt(10)
    p.font.italic = True
    p.font.color.rgb = DARK_GRAY

    add_centered_picture(s11, "scratch/fig2_benchmarks.png", 1.40, 3.50)

    bench_rows = [
        ["Field Deserialization", "1,420 ns", "185 ns", "2,890 ns", "1.55 ns (~3.4 ns view)", "119x faster than gRPC"],
        ["Heap Allocations / Msg", "14 allocs", "4 allocs", "38 allocs", "0 allocs (Arena borrow)", "Zero GC / allocator pressure"],
        ["Wire Framing Overhead", "240 B (HTTP)", "48 B (H2)", "450 B (Query)", "32 B (16B Hdr + 16B Tag)", "33% smaller than gRPC"],
        ["Throughput (1 Core)", "85,000 req/s", "340,000 req/s", "28,000 req/s", "2,450,000 req/s", "7.2x higher throughput"],
        ["p99.9 Tail Latency", "14.5 ms", "3.8 ms", "28.2 ms", "0.24 ms", "15.8x lower tail latency"],
    ]
    add_academic_table(s11, 0.55, 5.05, 12.23, 1.82, [2.2, 1.55, 1.55, 1.55, 2.48, 2.9],
                       ["Measured Metric", "REST+JSON", "gRPC+Proto", "GraphQL", "HyperII v3.0 (HNX+HES)", "Relative Speedup / Gain"],
                       bench_rows, font_size=9.2, header_size=9.8)

    # =========================================================================
    # SLIDE 12: PROJECT ARCHITECTURE EXPLAINED (TIERS 1–5)
    # =========================================================================
    s12 = prs.slides.add_slide(blank)
    add_academic_chrome(s12, 12, "05. Architecture (Part I)", "10-Tier Architecture Blueprint (Part I): Client Ingress to PQ Trust")

    s12.shapes.add_picture("scratch/fig3_arch_top.png", Inches(0.55), Inches(1.12), width=Inches(8.45))

    add_box(s12, 9.15, 1.12, 3.63, 5.75, "Tiers 1–5 Detailed Component Flow", [
        "• Tier 1 (sdks/): 7 foreign SDKs bind natively to hyperii_arc_buf_t slabs; FUI Studio streams 60 FPS RFC 6455 telemetry.",
        "• Tier 2 (ffi / bridge): 6 legacy ingress endpoints (REST, gRPC, GQL, SOAP, WS, MCP) normalize cleanly underneath into Slab_Pool; Poison_Latch traps panics via catch_unwind.",
        "• Tier 3 (hcs): ISO/IEC 14977 EBNF parser compiles 5 verbs into 1-RTT BADP DAGs; Tainted<T> isolates untrusted LLM inputs at FIDO2 HITL gates.",
        "• Tier 4 (hes): Dynamically chooses Aligned (1.55ns), Compact, or Columnar (64B SoA) over monotonic O(N)->O(1) arena cursors.",
        "• Tier 5 (crypto): Establishes 256B HGEI, 9-domain BLAKE3 isolation, X-Wing PQ KEM, ML-DSA-65, 15m Tree-KES, VM-GenID, HCAP/CCBF & 1 KiB Bao proofs."
    ], fill_rgb=LIGHT_BG, border_rgb=BLACK, title_size=11.5, body_size=9.3)

    # =========================================================================
    # SLIDE 13: PROJECT ARCHITECTURE EXPLAINED (TIERS 6–10)
    # =========================================================================
    s13 = prs.slides.add_slide(blank)
    add_academic_chrome(s13, 13, "05. Architecture (Part II)", "10-Tier Architecture Blueprint (Part II): Transport, Mesh & Substrates")

    s13.shapes.add_picture("scratch/fig4_arch_bottom.png", Inches(0.55), Inches(1.12), width=Inches(8.45))

    add_box(s13, 9.15, 1.12, 3.63, 5.75, "Tiers 6–10 Transport, Mesh & Substrates", [
        "• Tier 6 (hnx / xdp): 16B header + P0..P3 CPCP pools + <1 us DRR + 48b/16b HLC + FLIP fencing + HCache + Linux AF_XDP UMEM bypass (100 Mpps XSKMAP steering).",
        "• Tier 7 (hds-hnr): RFC 5780 9-state NAT probing -> 4 traversal tiers; GP-GFR 3-mode geometric routing + 64-bit EdgeBloomTrail loop drop + 256B Sphinx mixnet + BLE 5.4 PAwR (<1% duty).",
        "• Tier 8 (wasm / sim): Sandboxed Wasm plugins under PluginFuelLimiter + PluginMemorySandbox; FROST-BFT SMR, ZK-Rollups, Bao archives & PRNG chaos simulator.",
        "• Tier 9 (Substrates): LEO ISL, scintillation optics, soliton Kerr waveguides, anyon braiding, Stage 299 SNMU & Stage 300 HAMU.",
        "• Tier 10 (Certifier): TLA+/Kani/Tamarin + 282-gate CLI certifier + 9-gate CI pipeline."
    ], fill_rgb=LIGHT_BG, border_rgb=BLACK, title_size=11.5, body_size=9.2)

    # =========================================================================
    # SLIDE 14: END-TO-END REQUEST LIFECYCLE
    # =========================================================================
    s14 = prs.slides.add_slide(blank)
    add_academic_chrome(s14, 14, "05. Architecture (Part III)", "End-to-End Request Lifecycle: From Host Pointer to Quantum Latch")

    add_centered_picture(s14, "scratch/fig5_lifecycle_seq.png", 1.12, 3.65)

    add_bullets(s14, 0.55, 4.92, 6.0, 2.0, [
        ("Steps 1–3 (Zero-Copy Ingestion)", "Foreign host locks hyperii_arc_buf_t slab pointer without copying bytes; HCS checks Tainted<T> taint bit and builds a 1-RTT BADP promise DAG; HesArenaVerifier scans O(N) bounds opening 1.55 ns O(1) views."),
        ("Steps 4–5 (Crypto & Kernel Bypass)", "Crypto seals 1 KiB chunks with 64B Bao proofs, advances 15m Tree-KES keys & X-Wing secrets; HNX frames 16B header into CPCP P0..P3 pools and steers directly via XDP XSKMAP UMEM rings."),
    ], font_size=9.8, space_after=6)

    add_bullets(s14, 6.80, 4.92, 5.95, 2.0, [
        ("Steps 6–8 (Overlay Mesh & Consensus)", "GP-GFR routes around topological voids using EdgeBloomTrail loop suppression; Sphinx onions hide metadata; Wasm meters plugin fuel while FROST-BFT & ZK-Rollups commit Bao cold proofs."),
        ("Steps 9–10 (Substrates & Certification)", "SNMU (Stage 299) and HAMU (Stage 300) run 3-step profile/telemetry/monotonic-epoch lifecycles, emit 240B Keyed BLAKE3 MAC descriptors (<10ms SLO), and pass CONF-281/282."),
    ], font_size=9.8, space_after=6)

    # =========================================================================
    # SLIDE 15: ALL STACKS & TECHNOLOGIES (PART I — 11 RUST CRATES)
    # =========================================================================
    s15 = prs.slides.add_slide(blank)
    add_academic_chrome(s15, 15, "06. Technology Stack (Part I)", "Rust Core Stack: 11 Crates (~220k LOC), 4-Tier DAG & Memory Policy")

    crate_rows = [
        ["hyperii-crypto", "Tier 0 Root", "~45,000", "HgeiV3, TreeKesEngine, HCapTokenV3, XWingKem, BaoTree, SnmuUniversalSynthesisEngine", "#![forbid(unsafe_code)]"],
        ["hyperii-hes", "Tier 1 Wire", "~9,500", "HesCompact, HesStructView, HesArenaVerifier, HesColumnar (64B SoA alignment)", "#![forbid(unsafe_code)]"],
        ["hyperii-hds-hnr", "Tier 1 Mesh", "~8,200", "GpGfrRouter, EdgeBloomTrail (64b), Rfc5780NatMatrix, BlePawrScheduler", "#![forbid(unsafe_code)]"],
        ["hyperii-xdp", "Tier 1 I/O", "~5,100", "XdpDriver, UmemRing, XdpSocket, BpfFilterMap (Linux AF_XDP / XSKMAP bypass)", "Audited Syscall unsafe"],
        ["hyperii-hnx", "Tier 2 Net", "~42,000", "HnxShortHeaderV3, ClassCreditPools, DrrRelayScheduler, DualClockEnvelope, HAMU", "#![forbid(unsafe_code)]"],
        ["hyperii-hcs", "Tier 2 Spec", "~12,000", "HcsVerb, Tainted<T>, BadpPipeline, HitlEnclaveGate, ISO/IEC 14977 EBNF", "#![forbid(unsafe_code)]"],
        ["hyperii-wasm", "Tier 3 Exec", "~4,800", "WasmPluginEngine, PluginFuelLimiter, PluginMemorySandbox, HCap injection", "#![forbid(unsafe_code)]"],
        ["hyperii-bridge", "Tier 3 Edge", "~11,000", "ProtocolBridge (5-in-1), TranscoderEngine, StudioServer, WsTelemetryFeed", "#![forbid(unsafe_code)]"],
        ["hyperii-ffi", "Tier 3 ABI", "~6,500", "hyperii_v3.h, hyperii_arc_buf_t, ConnTransactionState, catch_unwind guard", "Miri-Audited C-ABI"],
        ["hyperii-cli", "Tier 3 Ops", "~47,500", "cmd_certify (282 gates), cmd_verify_vectors, cmd_bench_compare, 300 runners", "#![forbid(unsafe_code)]"],
        ["hyperii-sim", "Tier 3 Test", "~29,000", "ChaosSimEngine, AdversarialMatrix (16-pt bit-tamper), deterministic PRNG", "#![forbid(unsafe_code)]"],
    ]
    add_academic_table(s15, 0.55, 1.15, 12.23, 5.70, [1.55, 1.15, 0.95, 6.48, 2.1],
                       ["Crate", "DAG Tier", "Approx LOC", "Key Verified Primitives, Engines & Architectural Role", "Memory Safety Policy"],
                       crate_rows, font_size=8.9, header_size=9.5)

    # =========================================================================
    # SLIDE 16: ALL STACKS & TECHNOLOGIES (PART II — SDKS, PROVERS & CLOUD)
    # =========================================================================
    s16 = prs.slides.add_slide(blank)
    add_academic_chrome(s16, 16, "06. Technology Stack (Part II)", "Polyglot SDKs, Machine-Checked Formal Provers & Cloud-Native Stack")

    add_box(s16, 0.55, 1.18, 4.0, 5.65, "7 Foreign SDKs (sdks/) — Zero-Copy Slab", [
        "All foreign wrappers bind directly to hyperii_arc_buf_t pointers & release via hyperii_arc_buf_release:",
        "• C99 / C++20 (sdks/c-cpp): Raw hyperii_v3.h C99 & C++20 std::span RAII guard.",
        "• TypeScript (sdks/typescript): DataView over Uint8Array + 3-arg N-API finalizer.",
        "• Python 3.13 (sdks/python): Direct memoryview over hyperii_ffi.dll.",
        "• .NET 9 C# (sdks/dotnet): SafeHandle + ReadOnlySpan<byte> NuGet package.",
        "• Go 1.22+ (sdks/go): Pinned cgo zero-copy slab bridge.",
        "• Java 22+ / Kotlin (sdks/java-kotlin): Project Panama FFM MemorySegment.",
        "• Swift (sdks/swift-mobile): UnsafeRawBufferPointer + Data(bytesNoCopy:)."
    ], fill_rgb=WHITE, border_rgb=BLACK, title_size=11.5, body_size=9.5)

    add_box(s16, 4.72, 1.18, 4.0, 5.65, "Formal Verification Proofs (specs/)", [
        "HyperII relies on mathematical proof, not assumption:",
        "• Tamarin Prover (specs/tamarin/noise_xx_ik_xwing_v3.spthy): Symbolically proves X-Wing hybrid session secrecy, Tree-KES forward secrecy, and identity hiding under Dolev-Yao adversaries.",
        "• TLA+ Model Checker (specs/tlaplus/HNX_FLIP_CPCP_v3.tla): Proves Safety_NoZombieSideEffects, Safety_NoDoubleExecution, and Liveness_P0P1NeverStarvedByP3.",
        "• Kani Checker (specs/kani/harnesses.rs): Proves zero integer overflow or out-of-bounds panic in HesArenaVerifier and HnxShortHeaderV3::reconstruct_full_pn.",
        "• Standards: draft-hyperii-core-protocol-03.txt, EBNF, wire vectors & 531 ADRs."
    ], fill_rgb=LIGHT_BG, border_rgb=BLACK, title_size=11.5, body_size=9.5)

    add_box(s16, 8.88, 1.18, 3.9, 5.65, "Cloud, Container & Telemetry (deploy/)", [
        "Hardened enterprise runtime deployment:",
        "• Distroless OCI Image: Multi-stage gcr.io/distroless/cc-debian12:nonroot.",
        "• Hardened Kubernetes YAML: runAsNonRoot: true, readOnlyRootFilesystem: true, drop ALL capabilities (optional NET_RAW + BPF DaemonSet strictly for AF_XDP).",
        "• OpenTelemetry (Keyed BLAKE3): Cross-domain W3C traceparent forking over untrusted relays preventing traffic correlation.",
        "• Tactical FUI Studio (/v3/studio): 0px border tactical console, 3D wireframe globe, 16B HNX hex inspector & 60 FPS WebSocket feed."
    ], fill_rgb=WHITE, border_rgb=BLACK, title_size=11.5, body_size=9.5)

    # =========================================================================
    # SLIDE 17: FULL PROJECT SCOPE DEEPLY EXPLAINED
    # =========================================================================
    s17 = prs.slides.add_slide(blank)
    add_academic_chrome(s17, 17, "07. Full Project Scope", "Full Project Scope: Codebase Dimensions, Documentation & Audit Depth")

    scope_rows = [
        ["Engineering Progression", "300 Architectural Stages across 141 Phases", "Divided into Core Protocol (Eras 1–4) and Cryogenic/Quantum Substrates (Eras 5–7), documented in docs/STAGES_OF_IMPLEMENTATION.md."],
        ["Normative Decisions", "531 Architectural Decision Records (ADR-001..531)", "Every normative design decision mapped directly to concrete crate symbols and executable conformance gates in specs/adr/ADR-INDEX.md."],
        ["IETF Conformance Gates", "282 Automated Gates (CONF-001..CONF-282)", "Crossed the 8-bit binary gate boundary (CONF-256) into the 9-Bit Conformance Era; attested via HrsOpReceipt digest in `hyperii certify`."],
        ["Traceability & Security", "284 Chapters + Full STRIDE Matrix", "docs/MASTER_TRACEABILITY_MATRIX.md & audits/THREAT_MODEL_STRIDE.md cover spoofing, tampering, DoS, and SLO threats per stage."],
        ["Canonical Wire Format", "240-Byte #[repr(C)] Descriptors (Zero Padding)", "Enforced on all substrate engines (Stages 139–300) via compile-time `size_of` assertions & Keyed BLAKE3 MAC over bytes[0..208]."],
        ["Workspace Verification", "1,941 Automated Formal Tests (--locked)", "Covers unit, integration, deterministic PRNG chaos sims (hyperii-sim), 16-point tamper sweeps, and polyglot FFI/SDK runtimes."],
    ]
    add_academic_table(s17, 0.55, 1.18, 12.23, 5.65, [2.45, 3.65, 6.13],
                       ["Project Scope Dimension", "Verified Quantitative Scale", "Governance Artifacts & Engineering Verification Details"],
                       scope_rows, font_size=9.8, header_size=10.5)

    # =========================================================================
    # SLIDE 18: HOW MUCH WE HAVE DONE CURRENTLY
    # =========================================================================
    s18 = prs.slides.add_slide(blank)
    add_academic_chrome(s18, 18, "08. Current Completion Status", "How Much We Have Done: 100% of Core Architecture Completed")

    add_box(s18, 0.55, 1.14, 12.23, 0.82,
            "Quantitative Progress Summary: Zero Missing Stages in Planned Core Specification",
            ["All 300 planned engineering stages across 141 phases (100% Complete) are implemented, clippy-clean (-D warnings), tested (1,941/1,941 passed), and certified across 282/282 gates."],
            fill_rgb=LIGHT_BG, border_rgb=BLACK, border_pt=1.5, title_size=11.5, body_size=10.2)

    add_centered_picture(s18, "scratch/fig6_scope_progress.png", 2.06, 3.75)

    add_box(s18, 0.55, 5.95, 12.23, 0.90, "Historic Conformance Era Checkpoints Cleared", [
        "• Stage 80 (Phase 31): Core Protocol Production Release   • Stage 274 (CONF-256): 8-Bit Binary Boundary   • Stage 298 (CONF-280): Phase 140 Milestone   • Stage 300 (CONF-282): The 300-Stage Architecture Milestone"
    ], fill_rgb=WHITE, border_rgb=BLACK, title_size=10.8, body_size=9.8)

    # =========================================================================
    # SLIDE 19: WHAT WE BUILT ONE-BY-ONE (ERAS 1 TO 4)
    # =========================================================================
    s19 = prs.slides.add_slide(blank)
    add_academic_chrome(s19, 19, "08. Built Deliverables (Part I)", "What We Built One-by-One: Engineering Eras 1–4 (Stages 1–118)")

    era1_4_rows = [
        ["Era 1: Foundations &\nCore Networking\n(Ph 1–10 | Stg 1–38)\n[CONF-001..020]",
         "• Stages 1–10: Workspace #![forbid(unsafe_code)], HGEI 256-bit identity, 9-domain BLAKE3 separation, X-Wing KEM, Tree-KES ratchet, VM-GenID guard, 1 KiB Bao handshake, HES-Compact/Aligned/Columnar & EBNF DAG.\n"
         "• Stages 11–24: 16B HNX header, 4 CPCP credit pools, FLIP lease fencing, HLC dual clock, GP-GFR routing, RFC 5780 NAT traversal, BADP DAG, Tainted<T> firewall & live diagnostic gateway.\n"
         "• Stages 25–38: 60 FPS WebSocket telemetry, container & 7 polyglot SDK bundles, eBPF/XDP offload, Sphinx onion relays, Wasm micro-kernel, A2A swarms, TLA+ trace equivalence, ZK receipts & geo edge mesh."],
        ["Era 2: Hardware Enclaves\n& Formal Verification\n(Ph 11–20 | Stg 39–58)\n[CONF-021..040]",
         "• Stages 39–48: TPM 2.0 / Enclave remote attestation, 100 Mpps AF_XDP stress gate, Swarm MPC key sharding, Kani symbolic model checking, Geo-BFT consensus, PQ Lattice ZK verifier, sub-cent micro-payments & escrow.\n"
         "• Stages 49–58: Predictive topology eviction, planetary swarm simulation, local-first Delta-CRDT convergence, Delay-Tolerant Networking (DTN) custody store, blinded discovery, jurisdiction routing, multipath mobility & agility defense."],
        ["Era 3: Governance, Orbits\n& High-Speed Substrates\n(Ph 21–30 | Stg 59–80)\n[CONF-041..062]",
         "• Stages 59–68: Quota governance, human trust UX, Wasm plugin fuel sandboxes, W3C traceparent intermediaries, Deterministic NTP (DNTP), pluggable congestion engines, LEO orbital ISL routing & privacy-preserving OTLP tracing.\n"
         "• Stages 69–80: Blind edge caching, PQ agility rotation, BLE 5.4 PAwR mesh (<1% duty), 2-hop oblivious relaying, industrial IoT lifecycle, federated AI, RTGS financial settlement, confidential MPC enclaves & production soak release."],
        ["Era 4: Decentralized Rollups\n& Byzantine Consensus\n(Ph 31–50 | Stg 81–118)\n[CONF-063..100]",
         "• Stages 81–100: Multi-cloud K8s/Helm orchestration, adversarial self-certification, mesh self-healing, quantum identity rotation, ZK state rollups, intent routing, Data Availability Sampling, split-inference AI, Verifiable Randomness & anti-MEV ordering.\n"
         "• Stages 101–118: Constitutional governance, Proof-of-Time VDFs, cross-rollup atomic finality, Zero-RTT session ratchets, adaptive erasure FEC, verifiable credential latches, autonomous escalation & inter-ledger settlement."],
    ]
    add_academic_table(s19, 0.55, 1.15, 12.23, 5.70, [2.35, 9.88],
                       ["Architectural Era & Scope", "Concrete Subsystems, Crates, Protocols & Milestones Implemented"],
                       era1_4_rows, font_size=9.2, header_size=10)

    # =========================================================================
    # SLIDE 20: WHAT WE BUILT ONE-BY-ONE (ERAS 5 TO 7)
    # =========================================================================
    s20 = prs.slides.add_slide(blank)
    add_academic_chrome(s20, 20, "08. Built Deliverables (Part II)", "What We Built One-by-One: Eras 5–7 & Stage 299 / 300 Milestone")

    era5_6_rows = [
        ["Era 5: Advanced Physical,\nOptical & Cryo Substrates\n(Ph 51–100 | Stg 119–218)\n[CONF-101..200]",
         "• Stages 119–168: Account abstraction, QKD key injection, link bonding, FHE/TFHE encrypted computation, oblivious RAM (ORAM) eviction, subsea acoustic relays, neuromorphic SNN inference, photonic striping, DNA storage, HAPS links & differential privacy.\n"
         "• Stages 169–218: SNSPD photon arrays, Josephson parametric converters, Rydberg atom electrometry, RSFQ cryo coprocessors, Paul trapped-ion gates, NV diamond magnetometers, CPW resonators, optical tweezers & micro-Kelvin SQUID arrays."],
        ["Era 6: Space-Ground\nAnyonic Quantum Fabrics\n(Ph 101–140 | Stg 219–298)\n[CONF-201..280]",
         "• Stages 219–274: Continuous-Variable QKD, cluster-state blind QC, space-ground teleportation, cryogenic non-Abelian anyonic braiding memories, surface-code lattice surgery, syndrome decoders (SNAM), magic state distillation (SNAT), crossing CONF-256.\n"
         "• Stages 275–298: Orbital ephemeris time-transfer (HAMI), relativistic optical crosslink PAT (HAMJ), atmospheric turbulence scintillation mitigation (HAMK), topological entropy preservation (SNMQ) & soliton Kerr dispersion compensation (HAMN)."],
    ]
    add_academic_table(s20, 0.55, 1.15, 12.23, 2.75, [2.45, 9.78],
                       ["Architectural Era & Scope", "Concrete Subsystems & Substrate Interfaces Implemented"],
                       era5_6_rows, font_size=9.3, header_size=10)

    add_box(s20, 0.55, 4.05, 5.95, 2.80, "Era 7 — Stage 299: SNMU Engine (`CONF-281` / `ADR-530`)", [
        "• Crate: hyperii-crypto::nanowire_topological_braiding_universal_circuit_synthesis",
        "• Purpose: Cryogenic superconducting nanowire topological anyonic multi-qubit non-Abelian braiding universal fault-tolerant circuit compilation & unitary synthesis.",
        "• Wire Spec: 240B #[repr(C)] SnmuDescriptor (Magic SNMU [0x53,0x4E,0x4D,0x55]), domain HYPERII-V3-SNMU-UNIVERSAL-CIRCUIT-SYNTHESIS-V1.",
        "• Bounds & Profiles: 4 profiles (Braid Compile, Unitary Synth, Solovay-Kitaev, Autonomous Opt); temp [5mK, 50mK], depth [10..100k gates], synthesis fidelity >= 95.0%, latency <= 10.0 ms."
    ], fill_rgb=LIGHT_BG, border_rgb=BLACK, title_size=11, body_size=9.3)

    add_box(s20, 6.75, 4.05, 6.03, 2.80, "Era 7 — Stage 300: HAMU Fabric (`CONF-282` / `ADR-531`)", [
        "• Crate: hyperii-hnx::space_ground_cv_anyonic_interplanetary_frequency_comb_channelization_fabric",
        "• Purpose: Trans-atmospheric coherent space-to-ground continuous-variable interplanetary deep-space ultra-broadband optical frequency comb channelization & subcarrier demux.",
        "• Wire Spec: 240B #[repr(C)] HamuDescriptor (Magic HAMU [0x48,0x41,0x4D,0x55]), domain HYPERII-V3-HAMU-FREQUENCY-COMB-CHANNELIZATION-V1.",
        "• Milestone Significance: Formally completes Stage 300 across 141 phases, expanding workspace tests to 1,941 and conformance gates to 282."
    ], fill_rgb=WHITE, border_rgb=BLACK, title_size=11, body_size=9.3)

    # =========================================================================
    # SLIDE 21: MATHEMATICAL & CRYPTOGRAPHIC INVARIANTS VERIFIED
    # =========================================================================
    s21 = prs.slides.add_slide(blank)
    add_academic_chrome(s21, 21, "08. Formal Guarantees", "Deep Verification: 8 Mathematical Laws & Chaos Simulation Matrix")

    inv_rows = [
        ["1. Zero-Unsafe Law", "∀ m ∈ PureCrates: Unsafe(m) = ∅", "rustc #![forbid(unsafe_code)] at line 1 of all 9 pure protocol crates."],
        ["2. Canonical 240B Layout", "sizeof(Descriptor) ≡ 240 B (#[repr(C)])", "Compile-time assertion: assert!(core::mem::size_of::<T>() == 240); 0 padding bytes."],
        ["3. Pairwise Merkle Tree", "Reduction(N) = ceil(N / 2)", "Recursive .div_ceil(2) pairwise BLAKE3 tree reduction guaranteeing deterministic roots."],
        ["4. Keyed BLAKE3 MAC", "MAC = BLAKE3_Key([0x5A;32], [0..208] || Dom)", "Every 240B descriptor authenticates bytes[0..208] under unique ASCII domain strings."],
        ["5. Strict Monotonic Epoch", "Epoch(t + 1) > Epoch(t)", "Rejects non-monotonic or stagnant epoch transitions preventing state replay attacks."],
        ["6. Latency Budget SLO", "t_exec <= 10,000,000 ns (10.00 ms)", "Subsystems measure wall-clock elapsed duration; >10.0 ms fails execution immediately."],
        ["7. Distinct Endpoints", "tx_master_hgei != rx_target_hgei", "Blocks self-addressed endpoint collision & spoofing during Step 1 verification."],
        ["8. 16-Point Tamper Matrix", "∀ offset i ∈ 16 vectors: Verify(flip) = Err", "All unit, integration & chaos suites flip bits across header, payload, MAC & roots."],
    ]
    add_academic_table(s21, 0.55, 1.18, 12.23, 5.65, [2.5, 3.85, 5.88],
                       ["Formal Protocol Invariant", "Mathematical Law / Symbolic Constraint", "Automated Code & Chaos Verification Enforcement"],
                       inv_rows, font_size=9.8, header_size=10.5)

    # =========================================================================
    # SLIDE 22: WHAT IS NEXT & HOW MUCH IS LEFT TO IMPLEMENT
    # =========================================================================
    s22 = prs.slides.add_slide(blank)
    add_academic_chrome(s22, 22, "09. Future Trajectory", "What Comes Next & How Much Is Left to Implement?")

    add_centered_picture(s22, "scratch/fig7_horizon_roadmap.png", 1.12, 3.60)

    add_box(s22, 0.55, 4.86, 5.95, 2.00, "Completed Core vs. Remaining Hardware Horizon", [
        "• Core Protocol Backlog: 0% Remaining (300/300 Stages & 282/282 Conformance Gates 100% Complete).",
        "• Phases 142–155 (FPGA Silicon Synthesis): Compile hyperii-hes & hyperii-hnx directly into Verilog/VHDL bitstreams for AMD Alveo U50/U280 & Intel Agilex SmartNICs (< 80 ns wire-to-host latency).",
        "• Phases 156–170 (LEO Space Flight Trials): Integrate HAMU optical combs & HAME ephemeris trackers onto CubeSat optical payloads."
    ], fill_rgb=LIGHT_BG, border_rgb=BLACK, title_size=11, body_size=9.3)

    add_box(s22, 6.75, 4.86, 6.03, 2.00, "Standards Track, External Audits & Ecosystem Rollout", [
        "• IETF RFC Ratification: Advance draft-hyperii-core-protocol-03.txt through Transport (TSVWG) and Crypto Forum Research Group (CFRG) toward official RFC publication.",
        "• Independent Third-Party Audits: Black-box fuzzing, side-channel power analysis, and external formal audits of Tree-KES & X-Wing.",
        "• Global SDK Publishing: Public releases on crates.io, npm, PyPI, NuGet (.NET 9), pkg.go.dev, Maven Central, and Swift Package Index."
    ], fill_rgb=WHITE, border_rgb=BLACK, title_size=11, body_size=9.3)

    # =========================================================================
    # SLIDE 23: FULL VERIFICATION PROCESS — 9 ENTERPRISE GATES
    # =========================================================================
    s23 = prs.slides.add_slide(blank)
    add_academic_chrome(s23, 23, "10. Verification Process", "Enterprise CI/CD Process: The 9 Mandatory Gates (`verify-all.ps1`)")

    gate_rows = [
        ["Gate [1/9] — Rust Formatting", "Per-package cargo fmt -p <pkg> -- --check across all 11 crates (bypasses Win32 arg limits)", "PASS (0 formatting diffs)"],
        ["Gate [2/9] — Static Analysis", "cargo clippy --workspace --all-targets -- -D warnings across all binaries & tests", "PASS (0 warnings, 0 errors)"],
        ["Gate [3/9] — Supply Chain", "cargo deny check verifying CVE advisories, license allowlists, bans & crate sources", "PASS (Advisories/licenses OK)"],
        ["Gate [4/9] — Workspace Suite", "cargo test --workspace --locked (Unit tests, Integration tests & hyperii-sim Chaos)", "PASS (1,941 / 1,941 passed)"],
        ["Gate [5/9] — IETF Certifier", "hyperii certify (CONF-001..CONF-282) + hyperii verify-vectors (TV-1..TV-4)", "PASS (282 / 282 gates passed)"],
        ["Gate [6/9] — Contract Tooling", "hyperii contract codegen & bundle compiling .hcs EBNF specs across bindings", "PASS (Acyclic DAG validated)"],
        ["Gate [7/9] — Latches & Studio", "300 stage runners (snmu latch, hamu latch) + 13/13 HTTP/WS gateway sweep + OCI/K8s check", "PASS (13 / 13 endpoints live)"],
        ["Gate [8/9] — Native SDKs", "C99 ABI test_c_abi.exe, TypeScript DataView test.mjs & Python 3.13 memoryview", "PASS (Zero-copy slab verified)"],
        ["Gate [9/9] — Managed SDK", ".NET 9 C# SafeHandle build, execute & NuGet conformance package verification", "PASS (.NET 9 SafeHandle OK)"],
    ]
    add_academic_table(s23, 0.55, 1.18, 12.23, 5.65, [2.55, 7.08, 2.60],
                       ["Enterprise CI Gate", "Automated Command & Verification Scope", "Observed Result"],
                       gate_rows, font_size=9.5, header_size=10.2)

    # =========================================================================
    # SLIDE 24: CURRENT PROJECT FULL STATUS DASHBOARD
    # =========================================================================
    s24 = prs.slides.add_slide(blank)
    add_academic_chrome(s24, 24, "10. Full Status Dashboard", "Current Project Full Status: Codebase, Verification & Local Artifacts")

    status_rows = [
        ["Architecture Implementation", "300 / 300 Planned Stages across 141 Phases (Phase 141 — CONF-282 Milestone)", "100% COMPLETE"],
        ["Git Core Private Repository", "Pushed exclusively to https://github.com/NimnaOfficial/HyperII-Core-Private.git (Commit 2263c86)", "SYNCHRONIZED"],
        ["Automated Verification Suite", "1,941 / 1,941 formal tests passing across 11 crates (0 failed, 0 ignored)", "100% PASSING"],
        ["Normative IETF Certifier", "282 / 282 gates verified; HrsOpReceipt BLAKE3 digest: 0ac455503c9255fdf2558961...", "CERTIFIED"],
        ["Release CLI Latch Runners", "`hyperii snmu latch` (0.014 ms) & `hyperii hamu latch` (0.011 ms) — valid 240B BLAKE3 MACs", "VERIFIED"],
        ["Master Documentation Suite", "STAGES_OF_IMPLEMENTATION.md, ADR-INDEX.md (531), WIKI.md, STRIDE, Traceability Matrix", "SYNCHRONIZED"],
        ["Local Architecture Diagrams", "docs/hyperii_v3_architecture.drawio (155 cells, 0 overlaps) & fixed docs/hyperii_digrm_code.txt", "LOCAL (UNPUSHED)"],
        ["Local Executive Deliverables", "HyperII_v3_Comprehensive_Architecture_and_Roadmap_Report.pdf & 25-Slide Academic PPTX", "LOCAL (UNPUSHED)"],
    ]
    add_academic_table(s24, 0.55, 1.18, 12.23, 5.65, [2.85, 6.98, 2.40],
                       ["Project Domain / Subsystem", "Exact Measured State, Metrics & File/Commit Provenance", "Status"],
                       status_rows, font_size=9.6, header_size=10.2)

    # =========================================================================
    # SLIDE 25: CONCLUSION & ACADEMIC CONTRIBUTIONS
    # =========================================================================
    s25 = prs.slides.add_slide(blank)
    add_academic_chrome(s25, 25, "10. Conclusion", "Conclusion & Summary of Academic Engineering Contributions")

    add_box(s25, 0.55, 1.18, 12.23, 1.10,
            "Synthesized Engineering Conclusion",
            ["HyperII v3.0 (v3.0.0-FINAL) proves empirically and mathematically that API fragmentation, deserialization energy waste, post-quantum cryptographic exposure, and AI prompt injection can be resolved simultaneously within one zero-copy, memory-safe protocol architecture."],
            fill_rgb=LIGHT_BG, border_rgb=BLACK, border_pt=1.5, title_size=12.5, body_size=11)

    add_bullets(s25, 0.55, 2.50, 12.23, 3.25, [
        ("1. Quantitative Performance Leap", "Achieves 1.55 ns zero-copy field access (119x faster than gRPC), 0 heap allocations, 32B framing overhead, 2.45M req/s single-core throughput (7.2x vs gRPC), and 0.24 ms p99.9 tail latency."),
        ("2. Cryptographic & Formal Assurance", "Combines NIST Level 3 / CNSA 2.0 X-Wing KEM, 15-minute Tree-KES forward secrecy, 256-bit HGEI identities, and Tainted<T> AI safety—proven via Tamarin, TLA+, Kani, and Rust #![forbid(unsafe_code)]."),
        ("3. Total 300-Stage Core Completion", "All 300 stages, 141 phases, 531 ADRs, 282 conformance gates, 1,941 workspace tests, and 9 Enterprise CI gates pass with zero warnings and zero failures."),
        ("4. Clear Real-World Transition Path", "With 0% software protocol backlog remaining, HyperII advances directly into Phase 142+ FPGA SmartNIC silicon synthesis, LEO orbital optical testing, third-party audits, and IETF RFC standardization."),
    ], font_size=11.5, space_after=9)

    add_box(s25, 0.55, 5.95, 12.23, 0.82, "Formal Verification & Repository Attestation", [
        "Canonical Core Origin: HyperII-Core-Private (Commit 2263c86)   |   Master Verification Suite: scripts/verify-all.ps1 (All 9 Enterprise Gates Passed)"
    ], fill_rgb=WHITE, border_rgb=BLACK, title_size=11.5, body_size=10.5)

    prs.save(OUT_PPTX)
    print(f"[SUCCESS] Generated 25-slide expanded academic presentation: {os.path.abspath(OUT_PPTX)}")


if __name__ == "__main__":
    build_presentation()
