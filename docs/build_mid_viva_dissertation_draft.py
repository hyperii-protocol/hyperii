#!/usr/bin/env python3
"""
Build script for the NIBM HNDSE Final Project Mid-Viva Dissertation Draft:
  docs/HyperII_HNDSE_Mid_Viva_Dissertation_Draft.docx

Strictly conforms to the NIBM Dissertation Template OOXML specification:
  - A4 paper (210 mm x 297 mm), Margins: Left 1.5 in, Top/Bottom/Right 1.0 in
  - Times New Roman strictly throughout
  - Heading 1: 14 pt Bold; Heading 2: 13 pt Bold; Heading 3: 13 pt Bold Italic
  - Body text: 12 pt Regular, 1.5 line spacing, fully justified
  - Three Word sections:
      Section 1: Cover Page (unnumbered footer)
      Section 2: Preamble (lowerRoman centered footer i, ii, iii...)
      Section 3: Main Body Chapters 1-8 (decimal centered footer restarting at 1)
  - 7 embedded 300-DPI monochrome academic figures (Figure 3.1-3.5, 4.1, 5.1)
"""

from __future__ import annotations

import argparse
import re
import shutil
import zipfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.patches import FancyBboxPatch, Polygon
import numpy as np

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Mm, Pt, RGBColor


# =============================================================================
# PATHS & INSTITUTIONAL METADATA
# =============================================================================

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "docs"
TEMPLATE_DOCX_PATH = DOCS_DIR / "HDSE_FINAL_PROJECT_DISSERTATION.docx"
OUTPUT_DOCX_PATH = DOCS_DIR / "HyperII_HNDSE_Mid_Viva_Dissertation_Draft.docx"
TMP_FIGS_DIR = DOCS_DIR / "_dissertation_figs_tmp"

OFFICIAL_PROJECT_TITLE = (
    "HyperII v3.0: Unified Identity-First, Post-Quantum, Capability-Secured "
    "Binary Application Communication Architecture"
)
PROGRAMME_NAME = "Higher National Diploma in Software Engineering (HNDSE)"
BATCH_NUMBER = "HNDSE26.1F"
FACULTY_NAME = "School of Computing (SOC)"
INSTITUTE_NAME = "National Institute of Business Management"
CAMPUS_LOCATION = "Colombo-07"
SUPERVISOR_NAME = "[ENTER SUPERVISOR'S FULL NAME]"
SUBMISSION_DATE = "December 2026"

GROUP_MEMBERS = [
    ("1", "[ENTER MEMBER 1 FULL NAME]", "[ENTER INDEX NO. 1]"),
    ("2", "[ENTER MEMBER 2 FULL NAME]", "[ENTER INDEX NO. 2]"),
    ("3", "[ENTER MEMBER 3 FULL NAME]", "[ENTER INDEX NO. 3]"),
    ("4", "[ENTER MEMBER 4 FULL NAME]", "[ENTER INDEX NO. 4]"),
]

BLACK = RGBColor(0x00, 0x00, 0x00)
DARK_GRAY = RGBColor(0x22, 0x22, 0x22)
HEX_BLACK = "#000000"
HEX_DARK = "#2B2B2B"
HEX_MID = "#7A7A7A"
HEX_LIGHT = "#EAEAEA"
HEX_VLITE = "#F7F7F7"
HEX_WHITE = "#FFFFFF"

plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["Times New Roman", "DejaVu Serif"]
plt.rcParams["axes.edgecolor"] = HEX_BLACK
plt.rcParams["axes.linewidth"] = 1.0


# =============================================================================
# LOGO EXTRACTION & 7 MONOCHROME 300-DPI ACADEMIC DIAGRAMS
# =============================================================================

def extract_official_logo(tmp_dir: Path) -> Optional[Path]:
    """Extract the official NIBM crest from the NIBM template DOCX."""
    if not TEMPLATE_DOCX_PATH.exists():
        return None
    with zipfile.ZipFile(TEMPLATE_DOCX_PATH, "r") as zf:
        if "word/media/image1.png" in zf.namelist():
            out = tmp_dir / "nibm_logo.png"
            out.write_bytes(zf.read("word/media/image1.png"))
            return out
    return None


def _box(
    ax,
    x: float,
    y: float,
    w: float,
    h: float,
    text: str = "",
    fc: str = HEX_WHITE,
    ec: str = HEX_BLACK,
    lw: float = 1.1,
    ls: str = "-",
    fs: float = 8.8,
    bold: bool = False,
    va: str = "center",
    ha: str = "center",
    pad: float = 0.0,
    rounded: bool = False,
    text_y_offset: float = 0.0,
) -> None:
    if rounded:
        patch = FancyBboxPatch(
            (x, y), w, h,
            boxstyle="round,pad=0.02,rounding_size=0.14",
            facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls, zorder=2,
        )
    else:
        patch = patches.Rectangle(
            (x, y), w, h,
            facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls, zorder=2,
        )
    ax.add_patch(patch)
    if text:
        tx = x + w / 2.0 if ha == "center" else x + 0.12
        ty = (y + h / 2.0 if va == "center" else y + h - 0.12) + text_y_offset
        ax.text(
            tx, ty, text,
            ha=ha, va=va, fontsize=fs,
            fontweight="bold" if bold else "normal",
            color=HEX_BLACK, family="Times New Roman", zorder=3,
        )


def _arrow(
    ax, x1: float, y1: float, x2: float, y2: float,
    label: str = "", lw: float = 1.0, ls: str = "-",
    lx_off: float = 0.0, ly_off: float = 0.12, fs: float = 7.8,
    style: str = "-|>",
) -> None:
    ax.annotate(
        "", xy=(x2, y2), xytext=(x1, y1),
        arrowprops=dict(arrowstyle=style, color=HEX_BLACK, lw=lw, linestyle=ls, shrinkA=1, shrinkB=1),
        zorder=4,
    )
    if label:
        mx, my = (x1 + x2) / 2.0 + lx_off, (y1 + y2) / 2.0 + ly_off
        ax.text(
            mx, my, label, ha="center", va="center", fontsize=fs,
            family="Times New Roman", color=HEX_BLACK,
            bbox=dict(boxstyle="square,pad=0.12", facecolor=HEX_WHITE, edgecolor="none"),
            zorder=5,
        )


def _stick_actor(ax, cx: float, cy: float, label: str) -> None:
    head = patches.Circle((cx, cy + 0.30), 0.12, facecolor=HEX_WHITE, edgecolor=HEX_BLACK, lw=1.1, zorder=3)
    ax.add_patch(head)
    ax.plot([cx, cx], [cy + 0.18, cy - 0.14], color=HEX_BLACK, lw=1.1, zorder=3)
    ax.plot([cx - 0.18, cx + 0.18], [cy + 0.06, cy + 0.06], color=HEX_BLACK, lw=1.1, zorder=3)
    ax.plot([cx, cx - 0.15], [cy - 0.14, cy - 0.36], color=HEX_BLACK, lw=1.1, zorder=3)
    ax.plot([cx, cx + 0.15], [cy - 0.14, cy - 0.36], color=HEX_BLACK, lw=1.1, zorder=3)
    ax.text(cx, cy - 0.56, label, ha="center", va="top", fontsize=8.5, fontweight="bold", family="Times New Roman")


def generate_fig_3_1_use_case(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(9.6, 5.4), dpi=300)
    ax.set_xlim(0, 10.9)
    ax.set_ylim(0, 6.2)
    ax.axis("off")

    # System boundary widened so inner security ovals sit cleanly inside with right padding
    _box(ax, 2.10, 0.35, 6.10, 5.45, fc=HEX_WHITE, ec=HEX_BLACK, lw=1.4)
    ax.text(5.15, 5.56, "StandardDispatch + HyperII v3.0 System Boundary",
            ha="center", va="center", fontsize=10.0, fontweight="bold", family="Times New Roman")

    # Actors (Left & Right)
    _stick_actor(ax, 0.90, 4.45, "Public Reader")
    _stick_actor(ax, 0.90, 2.40, "Editorial\nAdministrator")
    _stick_actor(ax, 10.05, 4.45, "AI Triage\nAssistant")
    _stick_actor(ax, 10.05, 1.85, "Network / MITM\nAdversary")

    # Use cases (ellipses) — strictly inside [2.10 .. 8.20]
    use_cases = [
        (3.65, 4.85, 2.50, 0.54, "UC-1: Browse Feed & Read Stories", HEX_WHITE),
        (3.65, 4.05, 2.50, 0.54, "UC-2: Bookmark & Manage List", HEX_WHITE),
        (3.65, 3.20, 2.50, 0.56, "UC-3: Publish / Edit + Custom JSONB", HEX_VLITE),
        (3.65, 2.35, 2.50, 0.56, "UC-4: Stream 50 MiB Bulk Export (P3)", HEX_VLITE),
        (3.65, 1.50, 2.50, 0.56, "UC-5: Mint & Revoke HCap Sub-Tokens", HEX_LIGHT),
        (3.65, 0.72, 2.50, 0.54, "UC-6: Signed Human Enclave Delete", HEX_LIGHT),
        (6.90, 4.40, 2.05, 0.62, "Tainted<T> (0x05)\nTriage Gate", HEX_LIGHT),
        (6.90, 1.85, 2.05, 0.74, "Security Guards:\nX-Wing, FLIP,\nPoP & CCBF", HEX_LIGHT),
    ]
    for cx, cy, ew, eh, lbl, fc in use_cases:
        el = patches.Ellipse((cx, cy), ew, eh, facecolor=fc, edgecolor=HEX_BLACK, lw=1.0, zorder=3)
        ax.add_patch(el)
        ax.text(cx, cy, lbl, ha="center", va="center", fontsize=8.0, fontweight="bold" if fc != HEX_WHITE else "normal",
                family="Times New Roman", zorder=4)

    # Lines from actors
    for uc_y in (4.85, 4.05):
        ax.plot([1.18, 2.40], [4.45, uc_y], color=HEX_BLACK, lw=0.9)
    for uc_y in (3.20, 2.35, 1.50, 0.72):
        ax.plot([1.18, 2.40], [2.40, uc_y], color=HEX_BLACK, lw=0.9)
    ax.plot([9.75, 7.93], [4.45, 4.40], color=HEX_BLACK, lw=0.9)

    # Guard inclusion dashed lines with <<include>> labels
    for (x1, y1, x2, y2, lx, ly) in [
        (4.90, 3.20, 5.88, 4.35, 5.25, 3.92),
        (4.90, 1.50, 5.88, 1.85, 5.38, 1.84),
        (4.90, 0.72, 5.88, 1.72, 5.52, 1.10),
    ]:
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                    arrowprops=dict(arrowstyle="-|>", ls="--", color=HEX_DARK, lw=0.9))
        ax.text(lx, ly, "«include»", ha="center", va="center", fontsize=7.2, style="italic",
                family="Times New Roman", bbox=dict(boxstyle="square,pad=0.10", fc=HEX_WHITE, ec="none"), zorder=5)

    # Blocked adversary links outside boundary right edge (8.20)
    ax.plot([9.75, 7.93], [1.85, 1.85], color=HEX_BLACK, lw=1.1, ls=":")
    ax.text(9.05, 2.18, "Blocked Attacks:\nTamper / Replay /\nHijack / Inject",
            ha="center", va="bottom", fontsize=7.5, fontweight="bold", family="Times New Roman",
            bbox=dict(boxstyle="square,pad=0.18", fc=HEX_WHITE, ec=HEX_BLACK, lw=0.7), zorder=5)

    fig.tight_layout(pad=0.25)
    fig.savefig(out_path, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)


def generate_fig_3_2_conceptual_arch(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(9.2, 5.6), dpi=300)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6.4)
    ax.axis("off")

    ax.text(5.0, 6.18, "Mirror-Image Parity Testbed & 5-Layer HyperII Defense Model",
            ha="center", va="center", fontsize=10.5, fontweight="bold", family="Times New Roman")

    # Left Column: Legacy Stack
    _box(ax, 0.25, 1.35, 3.55, 4.50, fc=HEX_VLITE, ec=HEX_BLACK, lw=1.1, ls="--")
    ax.text(2.025, 5.63, "A. Legacy Baseline Stack (1 vCPU / 512 MiB)", ha="center", va="center",
            fontsize=8.8, fontweight="bold", family="Times New Roman")
    _box(ax, 0.45, 4.78, 3.15, 0.62, "React 19 Editorial UI (:5175)\nStandard JSON Fetch + Plain WSS", fc=HEX_WHITE, fs=8.0)
    _box(ax, 0.45, 3.70, 3.15, 0.80, "Node.js 22 / Express API (:3001/:3002)\nJSON Parse + Bearer JWT + No Enclave", fc=HEX_WHITE, fs=8.0)
    _box(ax, 0.45, 2.62, 3.15, 0.78, "Exposed Failure Modes (6/6)\nClear JSON, 5× Dupes, Token Replay, AI Inject", fc=HEX_LIGHT, fs=7.8, bold=True)
    _box(ax, 0.45, 1.54, 3.15, 0.78, "PostgreSQL 18 (:5433 — 127.0.0.1)\n2,012 Seeded Stories + JSONB Metadata", fc=HEX_WHITE, fs=8.0)
    _arrow(ax, 2.025, 4.78, 2.025, 4.50)
    _arrow(ax, 2.025, 3.70, 2.025, 3.40)
    _arrow(ax, 2.025, 2.62, 2.025, 2.32)

    # Right Column: HyperII v3.0 Stack (5 Layers)
    _box(ax, 4.15, 1.35, 5.60, 4.50, fc=HEX_WHITE, ec=HEX_BLACK, lw=1.3)
    ax.text(6.95, 5.63, "B. HyperII v3.0 Stack (Identical 1 vCPU / 512 MiB)", ha="center", va="center",
            fontsize=8.8, fontweight="bold", family="Times New Roman")
    _box(ax, 4.35, 4.82, 5.20, 0.58, "React 19 UI (:5176) -> Single Adapter -> Rust/WASM Engine (~278 KB)", fc=HEX_LIGHT, fs=8.0, bold=True)

    layers = [
        ("L1: PQ Wire Seal — X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305", HEX_WHITE),
        ("L2: Replay & FLIP — 64-Pkt Window + Content-Locked Idempotency Keys", HEX_VLITE),
        ("L3: Speed & QoS — HES-Aligned v3 (1.55 ns) + 4-Tier CPCP Lanes (P0-P3)", HEX_WHITE),
        ("L4: Identity & Cap — HgeiV3 + Transcript PoP + Offline WASM + 512B CCBF", HEX_VLITE),
        ("L5: AI Quarantine — Tainted<T> (0x05) + Parameter-Committed Enclave (0x04)", HEX_LIGHT),
    ]
    ly = 4.24
    for lbl, fc in layers:
        _box(ax, 4.35, ly, 5.20, 0.42, lbl, fc=fc, fs=7.8, bold=(fc == HEX_LIGHT))
        ly -= 0.48
    _box(ax, 4.35, 1.54, 5.20, 0.62, "Rust Axum Backend (:4000) -> PostgreSQL 18 (:5434 — 127.0.0.1)\nIdentical Schema + 2,012 Seeded Stories + Clean Block Logs", fc=HEX_WHITE, fs=8.0)
    _arrow(ax, 6.95, 4.82, 6.95, 4.66)

    # Bottom verification bar
    _box(ax, 0.25, 0.28, 3.00, 0.80, "Kali VM + Burp Suite Pro (:8080)\nLive MITM, Replay, Flood & Inject Probes", fc=HEX_WHITE, fs=7.8)
    _box(ax, 3.50, 0.28, 3.00, 0.80, "Grafana OTel LGTM (:3005)\nLive RPS, p95 Latency, RAM & Throttling", fc=HEX_LIGHT, fs=7.8, bold=True)
    _box(ax, 6.75, 0.28, 3.00, 0.80, "DBeaver Community SQL Inspector\nSide-by-Side Row & JSONB Parity (:5433/:5434)", fc=HEX_WHITE, fs=7.8)

    fig.tight_layout(pad=0.25)
    fig.savefig(out_path, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)


def generate_fig_3_3_component_arch(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(9.2, 5.2), dpi=300)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 5.8)
    ax.axis("off")

    ax.text(5.0, 5.56, "Modular Component & Trait Boundary Architecture of HyperII v3.0",
            ha="center", va="center", fontsize=10.2, fontweight="bold", family="Times New Roman")

    # Tiers left to right: Browser WASM -> Transport & Crypto -> Security Gateways -> Handlers & DB
    cols = [
        (0.25, 2.15, "Client Browser Tier\n(React 19 + WASM)", [
            ("EditorialTransport\n(Single Swap Adapter)", HEX_LIGHT),
            ("HyperIISession\n(X-Wing + AEAD Client)", HEX_WHITE),
            ("Client Key Vault\n(HgeiV3 + Sub-Tokens\n+ Ed25519 Enclave Sign)", HEX_VLITE),
        ]),
        (2.75, 2.25, "Wire & QoS Core\n(hyperii-crypto/hnx/hes)", [
            ("AEAD & PQ KEX\n(X-Wing + ChaCha20)", HEX_WHITE),
            ("HES-Aligned v3 Codec\n(1.55 ns Zero-Copy)", HEX_VLITE),
            ("HNX + 4-Tier CPCP\n(P0-P3 DRR Scheduler\n+ 64-Pkt Window + FLIP)", HEX_LIGHT),
        ]),
        (5.35, 2.25, "Verification Pipeline\n(L4-L5 Guards)", [
            ("Transcript PoP Engine\n(Session Key Binding)", HEX_WHITE),
            ("HCapTokenV3 + CCBF\n(512B Instant Revoke,\n74.31 µs/op)", HEX_LIGHT),
            ("AI Safety Wall (.hcs)\n(Tainted<T> 0x05 +\nParam Enclave 0x04)", HEX_VLITE),
        ]),
        (7.95, 1.80, "Domain & Storage\n(hyperii-bridge/PG18)", [
            ("22 Binary Operations\n(Posts, Auth, Export,\nTriage, Bookmarks)", HEX_WHITE),
            ("SQL Repository Layer\n(Parameterized Queries)", HEX_VLITE),
            ("PostgreSQL 18 (:5434)\n(users, posts + JSONB,\nbookmarks)", HEX_LIGHT),
        ]),
    ]

    for cx, cw, header, items in cols:
        _box(ax, cx, 0.40, cw, 4.85, fc=HEX_WHITE, ec=HEX_BLACK, lw=1.15)
        _box(ax, cx, 4.62, cw, 0.63, header, fc=HEX_LIGHT, ec=HEX_BLACK, lw=1.15, fs=8.2, bold=True)
        iy = 3.32
        for lbl, fc in items:
            _box(ax, cx + 0.12, iy, cw - 0.24, 1.08, lbl, fc=fc, ec=HEX_BLACK, lw=0.95, fs=7.7, bold=(fc == HEX_LIGHT))
            iy -= 1.34

    # Arrows connecting columns
    for ax_x in (2.40, 5.00, 7.60):
        _arrow(ax, ax_x, 3.86, ax_x + 0.35, 3.86, lw=1.2)
        _arrow(ax, ax_x, 2.52, ax_x + 0.35, 2.52, lw=1.2)
        _arrow(ax, ax_x, 1.18, ax_x + 0.35, 1.18, lw=1.2)

    fig.tight_layout(pad=0.25)
    fig.savefig(out_path, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)


def generate_fig_3_4_class_diagram(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(9.4, 5.6), dpi=300)
    ax.set_xlim(0, 10.2)
    ax.set_ylim(0, 6.2)
    ax.axis("off")

    ax.text(5.1, 5.96, "UML Class Diagram — Core HyperII v3.0 Security and Persistence Classes",
            ha="center", va="center", fontsize=10.2, fontweight="bold", family="Times New Roman")

    def uml_class(x: float, y: float, w: float, name: str, attrs: List[str], methods: List[str]) -> Tuple[float, float, float, float]:
        hdr_h = 0.36
        lh = 0.24
        attr_h = lh * len(attrs) + 0.10
        meth_h = lh * len(methods) + 0.10
        total_h = hdr_h + attr_h + meth_h
        # Name compartment
        _box(ax, x, y + attr_h + meth_h, w, hdr_h, name, fc=HEX_LIGHT, lw=1.1, fs=8.5, bold=True)
        # Attributes compartment
        _box(ax, x, y + meth_h, w, attr_h, "", fc=HEX_WHITE, lw=1.0)
        for i, a in enumerate(attrs):
            ax.text(x + 0.10, y + meth_h + attr_h - 0.15 - i * lh, a, ha="left", va="center", fontsize=7.4, family="Times New Roman")
        # Methods compartment
        _box(ax, x, y, w, meth_h, "", fc=HEX_VLITE, lw=1.0)
        for i, m in enumerate(methods):
            ax.text(x + 0.10, y + meth_h - 0.15 - i * lh, m, ha="left", va="center", fontsize=7.4, family="Times New Roman", fontweight="bold")
        return x, y, w, total_h

    uml_class(0.25, 3.35, 2.95, "HyperIISession",
              ["- session_hgei : [u8; 32]", "- key_epoch : u32", "- tx_pn : u64"],
              ["+ handshake_xwing() : SessionKeys", "+ seal_frame(op, data) : Bytes", "+ open_frame(bytes) : Frame"])

    uml_class(3.65, 3.10, 3.05, "HCapTokenV3",
              ["- token_id : [u8; 16]", "- audience_hgei : [u8; 32]", "- allowed_ops : u64", "- max_cost_budget : u32", "- expiry : u64"],
              ["+ attenuate(mask, ttl) : HCapTokenV3", "+ verify_chain(pop, ccbf) : Result"])

    uml_class(7.15, 3.55, 2.80, "CascadingBloomFilter",
              ["- bloom_512b : [u8; 512]", "- revoked_ids : Set<TokenId>"],
              ["+ revoke(token_id) : void", "+ is_revoked(token_id) : bool"])

    uml_class(1.25, 0.35, 3.55, "AiTaintEnclaveGuard",
              ["- approver_pk : Ed25519Pk", "- sanitizer_policy : TaintPolicy"],
              ["+ promote_trusted(input, policy) : ClearData", "+ verify_hitl_commitment(sig, op, id) : Result"])

    uml_class(5.45, 0.35, 3.55, "PostRepository",
              ["- pool : PgPool", "- table_posts : String ('posts')"],
              ["+ create_idempotent(flip, dto) : Post", "+ update_jsonb(id, metadata) : Post", "+ stream_export() : ByteStream"])

    # Clean UML association / dependency arrows
    _arrow(ax, 3.20, 4.40, 3.65, 4.40, label="binds", ly_off=0.14, fs=7.4)
    _arrow(ax, 6.70, 4.40, 7.15, 4.40, label="checks", ly_off=0.14, fs=7.4)
    _arrow(ax, 4.80, 3.10, 3.10, 1.95, label="authorises", lx_off=-0.42, ly_off=0.05, fs=7.4, ls="--")
    _arrow(ax, 4.80, 1.15, 5.45, 1.15, label="gates writes", ly_off=0.16, fs=7.4)
    _arrow(ax, 5.45, 3.10, 6.70, 2.20, label="persists", lx_off=0.35, ly_off=0.05, fs=7.4, ls="--")

    fig.tight_layout(pad=0.25)
    fig.savefig(out_path, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)


def generate_fig_3_5_sequence(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(9.5, 5.6), dpi=300)
    ax.set_xlim(0, 10.4)
    ax.set_ylim(0, 6.4)
    ax.axis("off")

    ax.text(5.2, 6.18, "End-to-End Authenticated, Capability-Checked & AI-Safe Request Sequence",
            ha="center", va="center", fontsize=10.0, fontweight="bold", family="Times New Roman")

    actors = [
        (0.95, "Browser WASM\n& Enclave"),
        (3.15, "HNX / CPCP &\nAEAD Engine"),
        (5.30, "PoP / HCap &\n512B CCBF"),
        (7.35, "AI Taint &\n0x04 Verifier"),
        (9.45, "PostgreSQL 18\n(:5434)"),
    ]
    for x, lbl in actors:
        _box(ax, x - 0.80, 5.38, 1.60, 0.56, lbl, fc=HEX_LIGHT, fs=7.8, bold=True)
        ax.plot([x, x], [5.38, 0.42], color=HEX_BLACK, lw=0.9, ls="--", zorder=1)

    steps = [
        (4.92, 0.95, 3.15, "1. X-Wing Hybrid Key Exchange + Ephemeral PoP Nonce", "-", 0.16, 0.0),
        (4.42, 3.15, 0.95, "2. Sealed Session Keys + Transcript Binding Established", "--", 0.16, 0.0),
        (3.92, 0.95, 3.15, "3. Encrypted Request Frame (P0–P3 Lane, FLIP Key, HES Payload)", "-", 0.16, 0.15),
        (3.40, 3.15, 5.30, "4. AEAD Unseal + 64-Pkt Anti-Replay + FLIP Deduplication", "-", 0.16, 0.0),
        (2.86, 5.30, 7.35, "5. Verify HgeiV3 PoP + Attenuated HCapTokenV3 + CCBF (74.31 µs)", "-", 0.16, 0.0),
        (2.30, 7.35, 0.95, "6. Challenge for Human Enclave Ed25519 Signature (0x04 Actions)", "--", 0.16, 0.0),
        (1.78, 0.95, 7.35, "7. Parameter-Committed Signed Approval + Sanitized Inputs (0x05 Clear)", "-", 0.16, 0.0),
        (1.24, 7.35, 9.45, "8. Verify Param Digest (40.42 µs) -> SQL Commit", "-", 0.16, 0.0),
        (0.70, 9.45, 0.95, "9. Committed Result Sealed in P2/P0 Express Lane Response", "--", 0.16, 0.0),
    ]
    for y, x1, x2, lbl, ls, loff, xoff in steps:
        _arrow(ax, x1, y, x2, y, label=lbl, lw=1.05, ls=ls, lx_off=xoff, ly_off=loff, fs=7.5)

    fig.tight_layout(pad=0.25)
    fig.savefig(out_path, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)


def generate_fig_3_6_erd(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(9.0, 4.9), dpi=300)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 5.4)
    ax.axis("off")

    ax.text(5.0, 5.16, "PostgreSQL 18 Relational & Semi-Structured JSONB Entity-Relationship Diagram",
            ha="center", va="center", fontsize=10.0, fontweight="bold", family="Times New Roman")

    def entity(x: float, y: float, w: float, title: str, fields: List[str]) -> None:
        hdr_h = 0.40
        row_h = 0.28
        body_h = row_h * len(fields) + 0.12
        _box(ax, x, y + body_h, w, hdr_h, title, fc=HEX_LIGHT, fs=8.8, bold=True)
        _box(ax, x, y, w, body_h, "", fc=HEX_WHITE)
        for idx, fld in enumerate(fields):
            ty = y + body_h - 0.18 - idx * row_h
            ax.text(x + 0.12, ty, fld, ha="left", va="center", fontsize=7.8, family="Times New Roman",
                    fontweight="bold" if "PK" in fld or "FK" in fld or "JSONB" in fld else "normal")

    entity(0.35, 1.25, 2.65, "users (Accounts: 2 Seeded)", [
        "PK  id : SERIAL",
        "UK  email : TEXT NOT NULL",
        "     password_hash : TEXT",
        "     full_name : TEXT",
        "     bio : TEXT",
        "     role : TEXT ('admin'|'reader')",
        "     created_at / updated_at",
    ])

    entity(3.65, 0.72, 3.05, "posts (2,012 Seeded Stories)", [
        "PK  id : SERIAL",
        "FK  author_id -> users(id)",
        "     title : TEXT NOT NULL",
        "UK  slug : TEXT NOT NULL",
        "     excerpt / content : TEXT",
        "     category : TEXT",
        "     tags : TEXT[]",
        "     published : BOOLEAN (2,011 T / 1 F)",
        "     views_count : INTEGER",
        "     metadata : JSONB (Extensible)",
        "     created_at / updated_at",
    ])

    entity(7.35, 1.95, 2.35, "bookmarks (Saved List)", [
        "PK,FK  user_id -> users(id)",
        "PK,FK  post_id -> posts(id)",
        "         created_at : TIMESTAMPTZ",
    ])

    # Relationships
    _arrow(ax, 3.00, 2.85, 3.65, 2.85, label="1 : N\n(authors)", ly_off=0.22, fs=7.8)
    _arrow(ax, 6.70, 2.48, 7.35, 2.48, label="1 : N\n(saved)", ly_off=0.22, fs=7.8)
    # users -> bookmarks orthogonal line across top
    ax.plot([1.68, 1.68, 8.52, 8.52], [3.73, 4.42, 4.42, 3.31], color=HEX_BLACK, lw=1.0)
    _arrow(ax, 8.52, 3.50, 8.52, 3.31, lw=1.0)
    ax.text(5.10, 4.58, "1 : N  user bookmarks (ON DELETE CASCADE, Shared Parity Ports :5433 Legacy / :5434 HyperII)",
            ha="center", va="center", fontsize=8.0, fontweight="bold", family="Times New Roman",
            bbox=dict(boxstyle="square,pad=0.15", fc=HEX_WHITE, ec="none"))

    # Note box bottom right
    _box(ax, 7.15, 0.72, 2.55, 0.92,
         "Parity Guarantee:\nExact schema & 2,012 rows\nin :5433 (Legacy) & :5434 (HyperII).\nJSONB accepts new fields live.",
         fc=HEX_VLITE, fs=7.5)

    fig.tight_layout(pad=0.25)
    fig.savefig(out_path, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)


def generate_fig_4_1_perf_charts(out_path: Path) -> None:
    fig, axes = plt.subplots(1, 3, figsize=(9.4, 3.8), dpi=300)
    labels = ["Legacy\nBaseline", "HyperII\nv3.0"]

    # Panel A: Throughput (RPS)
    ax = axes[0]
    vals = [715.27, 2875.90]
    bars = ax.bar(labels, vals, width=0.52, color=[HEX_LIGHT, HEX_DARK], edgecolor=HEX_BLACK, lw=1.1)
    ax.set_ylim(0, 3550)
    ax.set_title("A. Throughput (40 VUs)\n(Higher is Better)", fontsize=9.2, fontweight="bold", family="Times New Roman")
    ax.set_ylabel("Requests / Second (req/s)", fontsize=8.5, fontweight="bold", family="Times New Roman")
    ax.grid(axis="y", ls="--", lw=0.6, color="#C0C0C0")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2.0, v + 75, f"{v:,.2f}", ha="center", va="bottom",
                fontsize=8.2, fontweight="bold", family="Times New Roman")
    ax.text(0.24, 0.74, "4.02×\nHigher", transform=ax.transAxes, ha="center", va="center",
            fontsize=8.5, fontweight="bold", family="Times New Roman",
            bbox=dict(boxstyle="square,pad=0.25", fc=HEX_WHITE, ec=HEX_BLACK, lw=0.9))

    # Panel B: p95 Latency (ms)
    ax = axes[1]
    vals_b = [79.02, 15.79]
    bars_b = ax.bar(labels, vals_b, width=0.52, color=[HEX_LIGHT, HEX_DARK], edgecolor=HEX_BLACK, lw=1.1)
    ax.set_ylim(0, 96)
    ax.set_title("B. Tail Latency p95 (ms)\n(Lower is Better)", fontsize=9.2, fontweight="bold", family="Times New Roman")
    ax.set_ylabel("95th Percentile Latency (ms)", fontsize=8.5, fontweight="bold", family="Times New Roman")
    ax.grid(axis="y", ls="--", lw=0.6, color="#C0C0C0")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    for b, v in zip(bars_b, vals_b):
        ax.text(b.get_x() + b.get_width() / 2.0, v + 2.2, f"{v:.2f} ms", ha="center", va="bottom",
                fontsize=8.2, fontweight="bold", family="Times New Roman")
    ax.text(0.75, 0.62, "5.0×\nFaster", transform=ax.transAxes, ha="center", va="center",
            fontsize=8.5, fontweight="bold", family="Times New Roman",
            bbox=dict(boxstyle="square,pad=0.25", fc=HEX_WHITE, ec=HEX_BLACK, lw=0.9))

    # Panel C: Memory Usage (MiB)
    ax = axes[2]
    gx = np.arange(2)
    gw = 0.34
    leg_m = [53.67, 34.53]
    hyp_m = [25.50, 2.254]
    b1 = ax.bar(gx - gw / 2, leg_m, gw, label="Legacy", color=HEX_LIGHT, edgecolor=HEX_BLACK, lw=1.1)
    b2 = ax.bar(gx + gw / 2, hyp_m, gw, label="HyperII", color=HEX_DARK, edgecolor=HEX_BLACK, lw=1.1)
    ax.set_xticks(gx)
    ax.set_xticklabels(["40-VU\nLoad RAM", "Post-50 MiB\nExport RAM"], fontsize=8.2, fontweight="bold", family="Times New Roman")
    ax.set_ylim(0, 68)
    ax.set_title("C. Memory Footprint (MiB)\n(512 MiB Container Cap)", fontsize=9.2, fontweight="bold", family="Times New Roman")
    ax.set_ylabel("Container RSS Memory (MiB)", fontsize=8.5, fontweight="bold", family="Times New Roman")
    ax.grid(axis="y", ls="--", lw=0.6, color="#C0C0C0")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(frameon=True, facecolor=HEX_WHITE, edgecolor=HEX_BLACK, fontsize=7.6, loc="upper right")
    for b, v in zip(b1, leg_m):
        ax.text(b.get_x() + b.get_width() / 2.0, v + 1.3, f"{v:.2f}", ha="center", va="bottom", fontsize=7.6, family="Times New Roman")
    for b, v in zip(b2, hyp_m):
        s = f"{v:.3f}" if v < 10 else f"{v:.2f}"
        ax.text(b.get_x() + b.get_width() / 2.0, v + 1.3, s, ha="center", va="bottom", fontsize=7.6, fontweight="bold", family="Times New Roman")
    ax.text(0.81, 0.63, "15.3×\nLower", transform=ax.transAxes, ha="center", va="center",
            fontsize=8.0, fontweight="bold", family="Times New Roman",
            bbox=dict(boxstyle="square,pad=0.2", fc=HEX_WHITE, ec=HEX_BLACK, lw=0.8))

    for a in axes:
        for t in a.get_xticklabels() + a.get_yticklabels():
            t.set_fontsize(8.0)
            t.set_fontfamily("Times New Roman")

    fig.tight_layout(pad=0.6)
    fig.savefig(out_path, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)


def generate_fig_5_1_gantt(out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(9.2, 4.3), dpi=300)

    tasks = [
        ("1. Literature Survey & Problem Definition", 1, 3, "W1-W3 (Done)", "Done"),
        ("2. Protocol & Cryptographic Spec Design", 3, 4, "W3-W6 (Done)", "Done"),
        ("3. 11-Crate Rust Core & Formal Proofs", 5, 6, "W5-W10 (Done)", "Done"),
        ("4. WASM Bindings & Bridge Adapter", 9, 4, "W9-W12 (Done)", "Done"),
        ("5. Mirror StandardDispatch Prototype + DB", 11, 4, "W11-W14 (Done)", "Done"),
        ("6. 6-Demo Adversarial, k6 & Telemetry Suite", 13, 4, "W13-W16 (Done)", "Done"),
        ("7. Mid-Viva Presentation & Draft Dissertation", 15, 2, "W15-W17 (Done)", "Done"),
        ("8. Dry-Runs, User Survey & Final Defense", 17, 5, "W18-W22 (Planned)", "Planned"),
    ]
    tasks_rev = list(reversed(tasks))
    y_pos = np.arange(len(tasks_rev))

    for idx, (name, start, dur, tag, status) in enumerate(tasks_rev):
        fc = HEX_DARK if status == "Done" else HEX_LIGHT
        hatch = None if status == "Done" else "///"
        ax.barh(idx, dur, left=start, height=0.58, color=fc, edgecolor=HEX_BLACK, lw=1.0, hatch=hatch)
        ax.text(start + dur + 0.25, idx, tag,
                va="center", ha="left", fontsize=7.8, fontweight="bold", family="Times New Roman",
                bbox=dict(boxstyle="square,pad=0.10", fc=HEX_WHITE, ec="none"), zorder=5)

    ax.axvline(17.0, color=HEX_BLACK, ls="--", lw=1.2, zorder=3)
    ax.text(17.20, len(tasks_rev) - 0.55, "Mid-Viva Checkpoint (W17)",
            fontsize=8.0, fontweight="bold", family="Times New Roman", va="center")

    ax.set_yticks(y_pos)
    ax.set_yticklabels([t[0] for t in tasks_rev], fontsize=8.4, fontweight="bold", family="Times New Roman")
    ax.set_xlim(0.5, 27.0)
    ax.set_xticks(range(1, 24, 2))
    ax.set_xticklabels([f"W{i}" for i in range(1, 24, 2)], fontsize=8.0, family="Times New Roman")
    ax.set_xlabel("Project Timeline (Academic Weeks 1 to 22 — HNDSE26.1F)", fontsize=8.8, fontweight="bold", family="Times New Roman")
    ax.set_title("HyperII v3.0 Research & Engineering Development Gantt Schedule", fontsize=10.0, fontweight="bold", family="Times New Roman", pad=8)
    ax.grid(axis="x", ls=":", lw=0.6, color="#BFBFBF")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    done_patch = patches.Patch(facecolor=HEX_DARK, edgecolor=HEX_BLACK, label="Completed by Mid-Viva")
    plan_patch = patches.Patch(facecolor=HEX_LIGHT, edgecolor=HEX_BLACK, hatch="///", label="Post-Mid-Viva Planned")
    ax.legend(handles=[done_patch, plan_patch], loc="lower left", frameon=True, facecolor=HEX_WHITE, edgecolor=HEX_BLACK, fontsize=8.0)

    fig.tight_layout(pad=0.45)
    fig.savefig(out_path, dpi=300, facecolor=HEX_WHITE)
    plt.close(fig)


def generate_all_figures(tmp_dir: Path) -> Dict[str, Optional[Path]]:
    tmp_dir.mkdir(parents=True, exist_ok=True)
    figs: Dict[str, Optional[Path]] = {
        "logo": extract_official_logo(tmp_dir),
        "fig_3_1": tmp_dir / "fig_3_1_use_case.png",
        "fig_3_2": tmp_dir / "fig_3_2_conceptual_arch.png",
        "fig_3_3": tmp_dir / "fig_3_3_component_arch.png",
        "fig_3_4": tmp_dir / "fig_3_4_class_diagram.png",
        "fig_3_5": tmp_dir / "fig_3_5_sequence.png",
        "fig_3_6": tmp_dir / "fig_3_6_erd.png",
        "fig_4_1": tmp_dir / "fig_4_1_perf_charts.png",
        "fig_5_1": tmp_dir / "fig_5_1_gantt.png",
    }
    generate_fig_3_1_use_case(figs["fig_3_1"])  # type: ignore[arg-type]
    generate_fig_3_2_conceptual_arch(figs["fig_3_2"])  # type: ignore[arg-type]
    generate_fig_3_3_component_arch(figs["fig_3_3"])  # type: ignore[arg-type]
    generate_fig_3_4_class_diagram(figs["fig_3_4"])  # type: ignore[arg-type]
    generate_fig_3_5_sequence(figs["fig_3_5"])  # type: ignore[arg-type]
    generate_fig_3_6_erd(figs["fig_3_6"])  # type: ignore[arg-type]
    generate_fig_4_1_perf_charts(figs["fig_4_1"])  # type: ignore[arg-type]
    generate_fig_5_1_gantt(figs["fig_5_1"])  # type: ignore[arg-type]
    return figs


# =============================================================================
# OOXML & PYTHON-DOCX FORMATTING HELPERS
# =============================================================================

def set_rfonts(element, font_name: str = "Times New Roman") -> None:
    rPr = element.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    rFonts.set(qn("w:ascii"), font_name)
    rFonts.set(qn("w:hAnsi"), font_name)
    rFonts.set(qn("w:cs"), font_name)
    rFonts.set(qn("w:eastAsia"), font_name)


def style_run(run, size_pt: float = 12.0, bold: bool = False, italic: bool = False, color: RGBColor = BLACK) -> None:
    run.font.name = "Times New Roman"
    run.font.size = Pt(size_pt)
    run.font.bold = bold
    run.font.italic = italic
    run.font.color.rgb = color
    set_rfonts(run._r, "Times New Roman")


def add_rich_runs(p, text: str, size_pt: float = 12.0, default_bold: bool = False, default_italic: bool = False) -> None:
    """Parse lightweight **bold**, *italic*, and `term` inline markers cleanly without emitting backticks."""
    pattern = re.compile(r"(\*\*[^*]+\*\*|\*[^*]+\*|`[^`]+`)")
    pos = 0
    for m in pattern.finditer(text):
        if m.start() > pos:
            r = p.add_run(text[pos:m.start()])
            style_run(r, size_pt=size_pt, bold=default_bold, italic=default_italic)
        tok = m.group(0)
        if tok.startswith("**"):
            r = p.add_run(tok[2:-2])
            style_run(r, size_pt=size_pt, bold=True, italic=default_italic)
        elif tok.startswith("`"):
            r = p.add_run(tok[1:-1])
            style_run(r, size_pt=size_pt, bold=default_bold, italic=default_italic)
        else:
            r = p.add_run(tok[1:-1])
            style_run(r, size_pt=size_pt, bold=default_bold, italic=True)
        pos = m.end()
    if pos < len(text):
        r = p.add_run(text[pos:])
        style_run(r, size_pt=size_pt, bold=default_bold, italic=default_italic)


def configure_section_a4_margins(section) -> None:
    section.page_width = Mm(210)
    section.page_height = Mm(297)
    section.left_margin = Inches(1.5)
    section.right_margin = Inches(1.0)
    section.top_margin = Inches(1.0)
    section.bottom_margin = Inches(1.0)
    section.header_distance = Inches(0.5)
    section.footer_distance = Inches(0.5)


def set_section_page_number_format(section, fmt: str, start: int = 1) -> None:
    sectPr = section._sectPr
    for existing in sectPr.findall(qn("w:pgNumType")):
        sectPr.remove(existing)
    pgNum = OxmlElement("w:pgNumType")
    pgNum.set(qn("w:fmt"), fmt)
    pgNum.set(qn("w:start"), str(start))
    sectPr.append(pgNum)


def set_centered_page_footer(section) -> None:
    footer = section.footer
    footer.is_linked_to_previous = False
    for p in list(footer.paragraphs):
        p.text = ""
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.line_spacing = 1.0

    def _add_fld_run(fld_type: Optional[str] = None, instr: Optional[str] = None, text: Optional[str] = None):
        r = p.add_run()
        style_run(r, size_pt=12.0, bold=False)
        if fld_type:
            fc = OxmlElement("w:fldChar")
            fc.set(qn("w:fldCharType"), fld_type)
            r._r.append(fc)
        if instr:
            it = OxmlElement("w:instrText")
            it.set(qn("xml:space"), "preserve")
            it.text = instr
            r._r.append(it)
        if text:
            r.text = text

    _add_fld_run(fld_type="begin")
    _add_fld_run(instr=" PAGE ")
    _add_fld_run(fld_type="separate")
    _add_fld_run(text="1")
    _add_fld_run(fld_type="end")


def clear_footer(section) -> None:
    footer = section.footer
    footer.is_linked_to_previous = False
    for p in footer.paragraphs:
        p.text = ""


def configure_styles(doc: Document) -> None:
    styles = doc.styles

    normal = styles["Normal"]
    normal.font.name = "Times New Roman"
    normal.font.size = Pt(12)
    normal.font.color.rgb = BLACK
    set_rfonts(normal._element, "Times New Roman")
    normal.paragraph_format.line_spacing = 1.5
    normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    normal.paragraph_format.space_before = Pt(0)
    normal.paragraph_format.space_after = Pt(6)

    h1 = styles["Heading 1"]
    h1.font.name = "Times New Roman"
    h1.font.size = Pt(14)
    h1.font.bold = True
    h1.font.color.rgb = BLACK
    set_rfonts(h1._element, "Times New Roman")
    h1.paragraph_format.line_spacing = 1.5
    h1.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    h1.paragraph_format.space_before = Pt(0)
    h1.paragraph_format.space_after = Pt(12)
    h1.paragraph_format.keep_with_next = True

    h2 = styles["Heading 2"]
    h2.font.name = "Times New Roman"
    h2.font.size = Pt(13)
    h2.font.bold = True
    h2.font.color.rgb = BLACK
    set_rfonts(h2._element, "Times New Roman")
    h2.paragraph_format.line_spacing = 1.5
    h2.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    h2.paragraph_format.space_before = Pt(12)
    h2.paragraph_format.space_after = Pt(6)
    h2.paragraph_format.keep_with_next = True

    h3 = styles["Heading 3"]
    h3.font.name = "Times New Roman"
    h3.font.size = Pt(13)
    h3.font.bold = True
    h3.font.italic = True
    h3.font.color.rgb = BLACK
    set_rfonts(h3._element, "Times New Roman")
    h3.paragraph_format.line_spacing = 1.5
    h3.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    h3.paragraph_format.space_before = Pt(10)
    h3.paragraph_format.space_after = Pt(4)
    h3.paragraph_format.keep_with_next = True

    # Enable updateFields on open in settings.xml
    settings_el = doc.settings.element
    if settings_el.find(qn("w:updateFields")) is None:
        uf = OxmlElement("w:updateFields")
        uf.set(qn("w:val"), "true")
        settings_el.append(uf)


def add_chapter_heading(doc: Document, text: str, new_page: bool = True) -> None:
    p = doc.add_heading("", level=1)
    p.paragraph_format.page_break_before = new_page
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(12)
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.keep_with_next = True
    r = p.add_run(text)
    style_run(r, size_pt=14.0, bold=True)


def add_section_heading(doc: Document, text: str) -> None:
    p = doc.add_heading("", level=2)
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.keep_with_next = True
    r = p.add_run(text)
    style_run(r, size_pt=13.0, bold=True)


def add_subsection_heading(doc: Document, text: str) -> None:
    p = doc.add_heading("", level=3)
    p.paragraph_format.space_before = Pt(10)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.keep_with_next = True
    r = p.add_run(text)
    style_run(r, size_pt=13.0, bold=True, italic=True)


def add_body_para(doc: Document, text: str, space_after_pt: float = 6.0) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(space_after_pt)
    add_rich_runs(p, text, size_pt=12.0)


def add_bullet_para(doc: Document, text: str) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.left_indent = Inches(0.35)
    p.paragraph_format.first_line_indent = Inches(-0.18)
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(4)
    r_bul = p.add_run("\u2022  ")
    style_run(r_bul, size_pt=12.0, bold=True)
    add_rich_runs(p, text, size_pt=12.0)


def add_draft_note_box(doc: Document, note_text: str) -> None:
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = tbl.cell(0, 0)
    cell.width = Inches(5.7)
    tcPr = cell._tc.get_or_add_tcPr()
    tcPr.append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="F4F4F4"/>'))
    tcPr.append(parse_xml(
        f'<w:tcBorders {nsdecls("w")}>'
        '<w:top w:val="single" w:sz="6" w:space="0" w:color="000000"/>'
        '<w:left w:val="single" w:sz="18" w:space="0" w:color="000000"/>'
        '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="000000"/>'
        '<w:right w:val="single" w:sz="6" w:space="0" w:color="000000"/>'
        '</w:tcBorders>'
    ))
    p = cell.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(4)
    add_rich_runs(p, f"**[Mid-Viva Draft — To Be Expanded After Final Viva Dry-Runs]:** {note_text}", size_pt=12.0)
    sp = doc.add_paragraph()
    sp.paragraph_format.space_after = Pt(4)
    sp.paragraph_format.line_spacing = 1.5


def _set_cell_margins(cell, top_dxa: int = 80, bottom_dxa: int = 80, left_dxa: int = 110, right_dxa: int = 110) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    mar = OxmlElement("w:tcMar")
    for side, val in (("top", top_dxa), ("bottom", bottom_dxa), ("left", left_dxa), ("right", right_dxa)):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:w"), str(val))
        el.set(qn("w:type"), "dxa")
        mar.append(el)
    tcPr.append(mar)


_BOOKMARK_ID = 1


def _next_bookmark_id() -> int:
    global _BOOKMARK_ID
    val = _BOOKMARK_ID
    _BOOKMARK_ID += 1
    return val


def _extract_bookmark_name(caption: str) -> Optional[str]:
    m = re.match(r"^(Table|Figure)\s+([A-E0-9]+\.\d+):", caption.strip())
    if not m:
        return None
    return f"bm_{m.group(1).lower()}_{m.group(2).replace('.', '_')}"


def _wrap_para_bookmark(p, bm_name: str) -> None:
    bid = str(_next_bookmark_id())
    start = OxmlElement("w:bookmarkStart")
    start.set(qn("w:id"), bid)
    start.set(qn("w:name"), bm_name)
    end = OxmlElement("w:bookmarkEnd")
    end.set(qn("w:id"), bid)
    p._p.insert(1 if p._p.find(qn("w:pPr")) is not None else 0, start)
    p._p.append(end)


def add_pageref_field(p, bm_name: str, size_pt: float = 10.0) -> None:
    def _run_el(el):
        r = p.add_run()
        style_run(r, size_pt=size_pt)
        r._r.append(el)

    fc1 = OxmlElement("w:fldChar")
    fc1.set(qn("w:fldCharType"), "begin")
    fc1.set(qn("w:dirty"), "true")
    _run_el(fc1)

    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = f" PAGEREF {bm_name} \\h "
    _run_el(instr)

    fc2 = OxmlElement("w:fldChar")
    fc2.set(qn("w:fldCharType"), "separate")
    _run_el(fc2)

    r_hint = p.add_run("1")
    style_run(r_hint, size_pt=size_pt)

    fc3 = OxmlElement("w:fldChar")
    fc3.set(qn("w:fldCharType"), "end")
    _run_el(fc3)


def add_academic_table(
    doc: Document,
    caption: str,
    headers: List[str],
    rows: List[List[str]],
    col_widths_in: List[float],
    cell_size_pt: float = 11.0,
    cell_pad_v_dxa: int = 70,
) -> None:
    # Caption strictly ABOVE table
    cap = doc.add_paragraph()
    cap.alignment = WD_ALIGN_PARAGRAPH.LEFT
    cap.paragraph_format.line_spacing = 1.5
    cap.paragraph_format.space_before = Pt(8)
    cap.paragraph_format.space_after = Pt(4)
    cap.paragraph_format.keep_with_next = True
    r_cap = cap.add_run(caption)
    style_run(r_cap, size_pt=12.0, bold=True)
    bm = _extract_bookmark_name(caption)
    if bm:
        _wrap_para_bookmark(cap, bm)

    tbl = doc.add_table(rows=len(rows) + 1, cols=len(headers))
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False

    tblPr = tbl._tbl.tblPr
    tblPr.append(parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        '<w:top w:val="single" w:sz="6" w:space="0" w:color="000000"/>'
        '<w:left w:val="single" w:sz="4" w:space="0" w:color="000000"/>'
        '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="000000"/>'
        '<w:right w:val="single" w:sz="4" w:space="0" w:color="000000"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="000000"/>'
        '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="000000"/>'
        '</w:tblBorders>'
    ))

    # Header row
    hdr_row = tbl.rows[0]
    hdr_trPr = hdr_row._tr.get_or_add_trPr()
    hdr_trPr.append(OxmlElement("w:tblHeader"))
    hdr_trPr.append(OxmlElement("w:cantSplit"))
    for c_idx, h_text in enumerate(headers):
        cell = hdr_row.cells[c_idx]
        cell.width = Inches(col_widths_in[c_idx])
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        cell._tc.get_or_add_tcPr().append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="E6E6E6"/>'))
        _set_cell_margins(cell, 80, 80, 100, 100)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER if h_text.strip() == "Page" else WD_ALIGN_PARAGRAPH.LEFT
        p.paragraph_format.line_spacing = 1.15
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.keep_with_next = True
        add_rich_runs(p, h_text, size_pt=cell_size_pt, default_bold=True)

    # Data rows
    for r_idx, row_data in enumerate(rows):
        row = tbl.rows[r_idx + 1]
        trPr = row._tr.get_or_add_trPr()
        trPr.append(OxmlElement("w:cantSplit"))
        for c_idx, val in enumerate(row_data):
            cell = row.cells[c_idx]
            cell.width = Inches(col_widths_in[c_idx])
            cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
            _set_cell_margins(cell, cell_pad_v_dxa, cell_pad_v_dxa, 100, 100)
            p = cell.paragraphs[0]
            p.paragraph_format.line_spacing = 1.15
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            if val.startswith("{{PAGEREF:") and val.endswith("}}"):
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                add_pageref_field(p, val[10:-2], size_pt=cell_size_pt)
            else:
                p.alignment = WD_ALIGN_PARAGRAPH.LEFT
                add_rich_runs(p, val, size_pt=cell_size_pt)

    sp = doc.add_paragraph()
    sp.paragraph_format.space_before = Pt(0)
    sp.paragraph_format.space_after = Pt(6)
    sp.paragraph_format.line_spacing = 1.5


def add_figure_block(doc: Document, img_path: Path, caption: str, width_in: float = 5.6) -> None:
    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.paragraph_format.line_spacing = 1.15
    p_img.paragraph_format.space_before = Pt(6)
    p_img.paragraph_format.space_after = Pt(3)
    p_img.paragraph_format.keep_with_next = True
    r = p_img.add_run()
    r.add_picture(str(img_path), width=Inches(width_in))

    p_cap = doc.add_paragraph()
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cap.paragraph_format.line_spacing = 1.5
    p_cap.paragraph_format.space_before = Pt(0)
    p_cap.paragraph_format.space_after = Pt(10)
    r_cap = p_cap.add_run(caption)
    style_run(r_cap, size_pt=12.0, bold=True)
    bm = _extract_bookmark_name(caption)
    if bm:
        _wrap_para_bookmark(p_cap, bm)


def add_toc_field(doc: Document) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(6)

    def _run_el(el):
        r = p.add_run()
        style_run(r, size_pt=12.0)
        r._r.append(el)

    fc1 = OxmlElement("w:fldChar")
    fc1.set(qn("w:fldCharType"), "begin")
    fc1.set(qn("w:dirty"), "true")
    _run_el(fc1)

    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = r' TOC \o "1-3" \h \z \u '
    _run_el(instr)

    fc2 = OxmlElement("w:fldChar")
    fc2.set(qn("w:fldCharType"), "separate")
    _run_el(fc2)

    r_hint = p.add_run("Right-click and select 'Update Field' in Microsoft Word to refresh page numbers.")
    style_run(r_hint, size_pt=12.0, italic=True)

    fc3 = OxmlElement("w:fldChar")
    fc3.set(qn("w:fldCharType"), "end")
    _run_el(fc3)


def add_reference_para(doc: Document, ref_text: str) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.line_spacing = 1.5
    p.paragraph_format.left_indent = Inches(0.5)
    p.paragraph_format.first_line_indent = Inches(-0.5)
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(8)
    add_rich_runs(p, ref_text, size_pt=12.0)


# =============================================================================
# SECTION 1 & SECTION 2: PREAMBLE BUILDERS
# =============================================================================

def build_cover_and_preamble(doc: Document, figs: Dict[str, Optional[Path]]) -> None:
    # --- SECTION 1: COVER PAGE (UNNUMBERED) ---
    sec1 = doc.sections[0]
    configure_section_a4_margins(sec1)
    clear_footer(sec1)

    p_top = doc.add_paragraph()
    p_top.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_top.paragraph_format.space_before = Pt(18)
    p_top.paragraph_format.space_after = Pt(18)
    p_top.paragraph_format.line_spacing = 1.15
    if figs["logo"] and figs["logo"].exists():
        p_top.add_run().add_picture(str(figs["logo"]), width=Inches(1.85))
    else:
        r = p_top.add_run("[NATIONAL INSTITUTE OF BUSINESS MANAGEMENT LOGO]")
        style_run(r, size_pt=12.0, bold=True)

    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_title.paragraph_format.space_before = Pt(36)
    p_title.paragraph_format.space_after = Pt(18)
    p_title.paragraph_format.line_spacing = 1.5
    r_t = p_title.add_run(OFFICIAL_PROJECT_TITLE)
    style_run(r_t, size_pt=18.0, bold=True)

    p_sub = doc.add_paragraph()
    p_sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_sub.paragraph_format.space_before = Pt(6)
    p_sub.paragraph_format.space_after = Pt(60)
    p_sub.paragraph_format.line_spacing = 1.5
    r_s = p_sub.add_run(f"Mid-Viva Final Project Dissertation Draft  —  {BATCH_NUMBER}")
    style_run(r_s, size_pt=13.0, bold=True)

    for idx, line in enumerate([FACULTY_NAME, INSTITUTE_NAME, CAMPUS_LOCATION, SUBMISSION_DATE]):
        p_inst = doc.add_paragraph()
        p_inst.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_inst.paragraph_format.line_spacing = 1.5
        p_inst.paragraph_format.space_before = Pt(6 if idx == 0 else 2)
        p_inst.paragraph_format.space_after = Pt(4)
        r_i = p_inst.add_run(line)
        style_run(r_i, size_pt=13.0 if idx < 2 else 12.0, bold=(idx < 2))

    # --- SECTION 2: PREAMBLE (LOWER ROMAN i, ii, iii...) ---
    sec2 = doc.add_section(WD_SECTION.NEW_PAGE)
    configure_section_a4_margins(sec2)
    set_centered_page_footer(sec2)
    set_section_page_number_format(sec2, "lowerRoman", start=1)

    # Page i: Title Page
    p_tp_lbl = doc.add_paragraph()
    p_tp_lbl.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_tp_lbl.paragraph_format.space_before = Pt(0)
    p_tp_lbl.paragraph_format.space_after = Pt(14)
    p_tp_lbl.paragraph_format.line_spacing = 1.5
    style_run(p_tp_lbl.add_run(OFFICIAL_PROJECT_TITLE), size_pt=15.0, bold=True)

    p_by = doc.add_paragraph()
    p_by.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_by.paragraph_format.space_before = Pt(6)
    p_by.paragraph_format.space_after = Pt(10)
    p_by.paragraph_format.line_spacing = 1.5
    style_run(p_by.add_run("Submitted by"), size_pt=12.0, bold=True)

    add_academic_table(
        doc,
        caption="Project Group Authors (Equal Contribution Roster)",
        headers=["No.", "Student Full Name", "NIBM Index Number"],
        rows=[[n, nm, idx] for n, nm, idx in GROUP_MEMBERS],
        col_widths_in=[0.6, 3.2, 1.9],
        cell_size_pt=11.5,
    )

    for line, b in [
        (f"Supervised by: {SUPERVISOR_NAME}", False),
        (PROGRAMME_NAME, True),
        (f"{FACULTY_NAME}, {INSTITUTE_NAME} ({CAMPUS_LOCATION})", True),
        (SUBMISSION_DATE, False),
    ]:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.line_spacing = 1.5
        p.paragraph_format.space_after = Pt(6)
        style_run(p.add_run(line), size_pt=12.0, bold=b)

    p_stmt = doc.add_paragraph()
    p_stmt.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p_stmt.paragraph_format.line_spacing = 1.5
    p_stmt.paragraph_format.space_before = Pt(18)
    p_stmt.paragraph_format.space_after = Pt(6)
    add_rich_runs(
        p_stmt,
        '"The project is submitted in partial fulfillment of the requirement of the Higher National '
        f'Diploma in Software Engineering ({BATCH_NUMBER}) of National Institute of Business Management."',
        size_pt=12.0,
        default_italic=True,
    )

    # Page ii: Declaration Page
    doc.add_page_break()
    p_dh = doc.add_paragraph()
    p_dh.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p_dh.paragraph_format.line_spacing = 1.5
    p_dh.paragraph_format.space_before = Pt(0)
    p_dh.paragraph_format.space_after = Pt(12)
    style_run(p_dh.add_run("Declaration"), size_pt=14.0, bold=True)

    add_body_para(
        doc,
        '"We hereby declare that this dissertation represents our own work, conducted under the '
        f'supervision of {SUPERVISOR_NAME}, and has not been previously included in a thesis or '
        'dissertation submitted to this or any other institution for a degree, diploma, or other '
        'qualifications. We have adhered to the ethical guidelines of National Institute of Business '
        'Management and acknowledge all contributions made towards the completion of this research."',
        space_after_pt=16.0,
    )

    add_academic_table(
        doc,
        caption="Student Declarations and Signatures",
        headers=["Student Full Name", "Index Number", "Signature", "Date"],
        rows=[[nm, idx, "______________", "________"] for _, nm, idx in GROUP_MEMBERS],
        col_widths_in=[2.1, 1.35, 1.35, 0.9],
        cell_size_pt=11.0,
    )

    p_sup = doc.add_paragraph()
    p_sup.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p_sup.paragraph_format.line_spacing = 1.5
    p_sup.paragraph_format.space_before = Pt(6)
    p_sup.paragraph_format.space_after = Pt(6)
    add_rich_runs(
        p_sup,
        f"**Supervisor Verification:** Signed: _____________________   Date: __________   ({SUPERVISOR_NAME})",
        size_pt=12.0,
    )

    # Page iii: Table of Contents
    doc.add_page_break()
    p_toc = doc.add_paragraph()
    p_toc.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p_toc.paragraph_format.line_spacing = 1.5
    p_toc.paragraph_format.space_after = Pt(10)
    style_run(p_toc.add_run("Table of Contents"), size_pt=14.0, bold=True)
    add_toc_field(doc)

    # Page iv+: List of Keywords, Abbreviated Terms, Tables and Figures
    doc.add_page_break()
    p_kw = doc.add_paragraph()
    p_kw.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p_kw.paragraph_format.line_spacing = 1.5
    p_kw.paragraph_format.space_after = Pt(8)
    style_run(p_kw.add_run("List of Keywords, Abbreviated Terms, Tables and Figures"), size_pt=14.0, bold=True)

    p_kwh = doc.add_paragraph()
    p_kwh.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p_kwh.paragraph_format.line_spacing = 1.5
    p_kwh.paragraph_format.space_after = Pt(4)
    style_run(p_kwh.add_run("Keywords"), size_pt=13.0, bold=True)
    add_body_para(
        doc,
        "Post-Quantum Cryptography, X-Wing Key Encapsulation, Capability-Based Security, Cascading Bloom Filter, "
        "Information-Flow Control, Prompt Injection Defence, Zero-Copy Binary Serialisation, WebAssembly, "
        "Head-of-Line Blocking Elimination, Microservices Transport.",
    )

    p_ab = doc.add_paragraph()
    p_ab.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p_ab.paragraph_format.line_spacing = 1.5
    p_ab.paragraph_format.space_before = Pt(8)
    p_ab.paragraph_format.space_after = Pt(4)
    style_run(p_ab.add_run("List of Abbreviated Terms"), size_pt=13.0, bold=True)

    abbr_rows = [
        ["AEAD", "Authenticated Encryption with Associated Data (ChaCha20-Poly1305)"],
        ["API", "Application Programming Interface"],
        ["CCBF", "Cascading Bloom Filter (512-byte constant-time revocation structure)"],
        ["CPCP", "Class-Credit Partitioned Channels (4-tier priority queue scheduling)"],
        ["DBeaver", "Universal Database Inspection and SQL Query Client"],
        ["DPoP", "Demonstrating Proof-of-Possession (IETF RFC 9449)"],
        ["ERD", "Entity-Relationship Diagram"],
        ["FLIP", "Fenced Lease-Idempotency Protocol (BLAKE3 deduplication lease)"],
        ["HCapTokenV3", "HyperII Version 3 Delegable Holder-of-Key Capability Token"],
        ["HES-Aligned v3", "HyperII Zero-Copy Binary Frame Serialisation Layout"],
        ["HgeiV3", "HyperII Global Endpoint Identity Version 3 (self-certifying 256-bit key)"],
        ["HNDL", "Harvest Now, Decrypt Later (post-quantum archival interception threat)"],
        ["JSONB", "Binary JavaScript Object Notation (PostgreSQL semi-structured column type)"],
        ["KEM", "Key Encapsulation Mechanism (ML-KEM-768 / X-Wing)"],
        ["MITM", "Man-in-the-Middle Network Interception"],
        ["OTel / LGTM", "OpenTelemetry with Loki, Grafana, Tempo, and Mimir/Prometheus Stack"],
        ["PoP", "Transcript-Bound Proof-of-Possession Signature"],
        ["RPS / p95", "Requests per Second / 95th Percentile Response Latency"],
        ["WASM", "WebAssembly Client Cryptographic Execution Sandbox"],
    ]
    add_academic_table(
        doc,
        caption="Abbreviated Terms Used Throughout the Dissertation",
        headers=["Abbreviation", "Full Terminology and Functional Meaning"],
        rows=abbr_rows,
        col_widths_in=[1.45, 4.25],
        cell_size_pt=10.0,
        cell_pad_v_dxa=38,
    )

    p_lot = doc.add_paragraph()
    p_lot.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p_lot.paragraph_format.line_spacing = 1.5
    p_lot.paragraph_format.space_before = Pt(6)
    p_lot.paragraph_format.space_after = Pt(4)
    p_lot.paragraph_format.keep_with_next = True
    style_run(p_lot.add_run("List of Tables"), size_pt=13.0, bold=True)
    lot_rows = [
        ["Table 1.1", "Comparative Research Gap Matrix Against Existing Security and Transport Standards", "{{PAGEREF:bm_table_1_1}}"],
        ["Table 2.1", "Summary of Development, Analytical, AI-Assisted, and Verification Tools", "{{PAGEREF:bm_table_2_1}}"],
        ["Table 2.2", "Multi-Layer Testing and Verification Coverage Matrix", "{{PAGEREF:bm_table_2_2}}"],
        ["Table 3.1", "Problem-to-Solution Traceability Matrix Across All Six Security and Scale Failures", "{{PAGEREF:bm_table_3_1}}"],
        ["Table 3.2", "PostgreSQL 18 Parity Database Schema and In-Memory Security Structures", "{{PAGEREF:bm_table_3_2}}"],
        ["Table 4.1", "Controlled Parity Configuration Between Legacy and HyperII Evaluation Stacks", "{{PAGEREF:bm_table_4_1}}"],
        ["Table 4.2", "Verified Security Defence Outcomes Across All Six Live Demonstrations", "{{PAGEREF:bm_table_4_2}}"],
        ["Table 4.3", "Symmetric Resource and Performance Benchmark Summary (1.0 vCPU / 512 MiB Cap)", "{{PAGEREF:bm_table_4_3}}"],
        ["Table 5.1", "Estimated Project Development Cost Breakdown (Sri Lankan LKR and USD)", "{{PAGEREF:bm_table_5_1}}"],
        ["Table 5.2", "Target Market Segments, Regulatory Drivers, and HyperII Value Proposition", "{{PAGEREF:bm_table_5_2}}"],
        ["Table A.1", "Detailed Academic Development Milestones and Weekly Work Breakdown", "{{PAGEREF:bm_table_a_1}}"],
        ["Table B.1", "Granular Infrastructure, Licensing, and Engineering Effort Costing Sheet", "{{PAGEREF:bm_table_b_1}}"],
        ["Table D.1", "Formal Supervisor Consultation and Mid-Viva Review Minutes Log", "{{PAGEREF:bm_table_d_1}}"],
        ["Table E.1", "Six-Demonstration Verification Protocol and Outcome Summary Matrix", "{{PAGEREF:bm_table_e_1}}"],
    ]
    add_academic_table(
        doc,
        caption="Index of Tables",
        headers=["Table Ref.", "Title", "Page"],
        rows=lot_rows,
        col_widths_in=[1.05, 4.00, 0.65],
        cell_size_pt=10.0,
        cell_pad_v_dxa=38,
    )

    p_lof = doc.add_paragraph()
    p_lof.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p_lof.paragraph_format.line_spacing = 1.5
    p_lof.paragraph_format.space_before = Pt(6)
    p_lof.paragraph_format.space_after = Pt(4)
    p_lof.paragraph_format.keep_with_next = True
    style_run(p_lof.add_run("List of Figures"), size_pt=13.0, bold=True)
    lof_rows = [
        ["Figure 3.1", "Use Case Diagram — StandardDispatch Actors and HyperII v3.0 Security Gates", "{{PAGEREF:bm_figure_3_1}}"],
        ["Figure 3.2", "Conceptual System Architecture — Mirror-Image Parity Testbed and Five-Layer Model", "{{PAGEREF:bm_figure_3_2}}"],
        ["Figure 3.3", "Modular Component and Trait Boundary Architecture of HyperII v3.0", "{{PAGEREF:bm_figure_3_3}}"],
        ["Figure 3.4", "UML Class Diagram — Core HyperII v3.0 Security and Persistence Classes", "{{PAGEREF:bm_figure_3_4}}"],
        ["Figure 3.5", "Sequence Diagram — End-to-End Authenticated, Capability-Checked, and AI-Safe Lifecycle", "{{PAGEREF:bm_figure_3_5}}"],
        ["Figure 3.6", "Entity-Relationship Diagram — PostgreSQL 18 Parity Database Schema", "{{PAGEREF:bm_figure_3_6}}"],
        ["Figure 4.1", "Empirical Performance Comparison Charts (Throughput RPS, p95 Latency, Memory Footprint)", "{{PAGEREF:bm_figure_4_1}}"],
        ["Figure 5.1", "Project Development Timeline and Gantt Schedule (Weeks 1 to 22)", "{{PAGEREF:bm_figure_5_1}}"],
    ]
    add_academic_table(
        doc,
        caption="Index of Figures",
        headers=["Figure Ref.", "Title", "Page"],
        rows=lof_rows,
        col_widths_in=[1.05, 4.00, 0.65],
        cell_size_pt=10.0,
        cell_pad_v_dxa=38,
    )


# =============================================================================
# SECTION 3: MAIN BODY CHAPTERS 1-8 (ARABIC NUMERALS RESTARTING AT 1)
# =============================================================================

def build_chapter_1(doc: Document) -> None:
    add_chapter_heading(doc, "Chapter 1: Introduction", new_page=False)

    add_section_heading(doc, "1.1 Introduction of the Domain and Evaluation Platform")
    add_body_para(
        doc,
        "Modern digital enterprises across banking, healthcare, digital publishing, and cloud software increasingly "
        "rely on networked Application Programming Interfaces (APIs) to coordinate web interfaces, background batch "
        "workers, real-time notifications, and Large Language Model (LLM) assistants. Over the past decade, organisations "
        "adopted loosely coupled HTTP/JSON web endpoints paired with bearer JSON Web Tokens (JWTs) and Transport Layer "
        "Security (TLS) because of rapid tooling convenience. While suitable for early interactive prototypes, this "
        "conventional baseline exposes systemic security fragility, poor resource efficiency under CPU and memory caps, "
        "and heightened vulnerability once autonomous AI triage tools are granted write privileges."
    )
    add_body_para(
        doc,
        "To examine these limitations within an authentic, measurable software domain rather than synthetic micro-loops "
        "alone, this research establishes **StandardDispatch**, a realistic multi-user editorial publishing and content "
        "management domain backed by a relational and semi-structured PostgreSQL 18 datastore containing **2,012 articles** "
        "(12 featured editorial dispatches and 2,000 historical briefs). StandardDispatch exercises everyday enterprise "
        "workflows including authenticated editorial publishing, public browsing, extensible attribute editing, high-volume "
        "archive exports, and AI-assisted moderation triage. **HyperII v3.0** is engineered as a unified binary protocol, "
        "identity-first security substrate, and single-adapter browser/server runtime capable of upgrading such platforms "
        "without altering user interfaces or rewriting relational schemas."
    )

    add_section_heading(doc, "1.2 Research Gap")
    add_body_para(
        doc,
        "Although individual cryptographic and transport standards address isolated weaknesses in modern web systems, "
        "existing literature reveals a sharp lack of unified, end-to-end protocols suitable for browser-to-service deployment. "
        "First, standard TLS 1.3 key exchanges remain vulnerable to **Harvest Now, Decrypt Later (HNDL)** interception until "
        "post-quantum mechanisms are deployed end to end (Rescorla, 2018). The National Institute of Standards and Technology "
        "(NIST) standardised **ML-KEM** in FIPS 203 to resist quantum decryption (NIST, 2024), while Connolly, Schwabe and "
        "Westerbaan (2024) formalised **X-Wing**, a hybrid combiner uniting X25519 elliptic-curve Diffie-Hellman with "
        "ML-KEM-768 so confidentiality holds unless both classical and lattice assumptions fail simultaneously. However, "
        "post-quantum TLS handshakes alone protect only the outer network hop; once traffic terminates at a reverse proxy "
        "or inspection tool, internal payloads revert to plaintext JSON."
    )
    add_body_para(
        doc,
        "Second, ambient bearer credentials enable trivial token replay if stolen from developer tools, logs, or compromised "
        "client storage (OWASP Foundation, 2023a). IETF RFC 9449 (**OAuth 2.0 DPoP**) binds tokens to an asymmetric proof key "
        "to defeat replay (Fett et al., 2023), and IETF RFC 9421 defines cryptographic signing for HTTP message components "
        "(Backman, Richer & Sporny, 2024). Even so, neither specification inherently delivers offline attenuation of child "
        "permissions, sub-millisecond in-memory tree revocation, or immunity against multi-retry race conditions during writes. "
        "Third, whilst authenticated symmetric ciphers such as **ChaCha20-Poly1305** achieve high software throughput in RFC 8439 "
        "(Nir & Langley, 2018), mainstream web APIs still incur massive CPU and memory penalties repeatedly serialising UTF-8 JSON text."
    )
    add_body_para(
        doc,
        "Fourth, integrating LLM assistants introduces **Indirect Prompt Injection**, wherein adversarial instructions hidden "
        "inside innocuous user prose manipulate connected backend tools into unauthorised mutations (Greshake et al., 2023; "
        "OWASP Foundation, 2023b). Word-list sanitisation fails trivially against polite phishing phrasing. Currently, no widely "
        "adopted lightweight application protocol integrates post-quantum wire sealing, idempotent write fencing, zero-copy "
        "priority scheduling, holder-of-key capability delegation, and structural information-flow taint tracking behind a "
        "drop-in web frontend adapter."
    )

    add_academic_table(
        doc,
        caption="Table 1.1: Comparative Research Gap Matrix Against Existing Security and Transport Standards",
        headers=["Existing Standard / Approach", "Primary Strength", "Unresolved Gap Addressed by HyperII v3.0"],
        rows=[
            ["TLS 1.3 + HTTP/1.1 JSON\n(Rescorla, 2018)", "Ubiquitous transport confidentiality across browsers",
             "Breaks at proxies (cleartext JSON), HoL blocking under bulk exports, classical KEX exposure"],
            ["NIST ML-KEM / X-Wing\n(NIST, 2024; Connolly et al., 2024)", "Quantum-safe hybrid session establishment",
             "Protects link keys only; provides no deduplication, QoS lanes, capability attenuation, or AI safety"],
            ["OAuth DPoP & HTTP Msg Sig\n(Fett et al., 2023; Backman et al., 2024)", "Prevents stolen bearer token replay via sender PoP",
             "Relies on verbose HTTP headers; lacks offline sub-token attenuation and 512B instant revocation"],
            ["Conventional LLM Guardrails\n(Greshake et al., 2023)", "Regex/keyword filtering on prompts",
             "Bypassed by polite semantic attacks; lacks compile/wire-level Tainted<T> flow & parameter sealing"],
        ],
        col_widths_in=[1.85, 1.70, 2.15],
        cell_size_pt=10.5,
    )

    add_section_heading(doc, "1.3 Research Problem Definition")
    add_body_para(
        doc,
        "**Problem Statement 1 (Structural Security & AI Safety Deficit):** Conventional web applications separate TLS link "
        "encryption, bearer token authentication, duplicate-write locking, and AI sanitisation across disjoint middleware "
        "layers; consequently, attackers can inspect or alter proxy-terminated payloads, duplicate database rows via concurrent "
        "retries, replay stolen credentials across devices, and trigger unauthorised AI actions using ordinary unsanitised prose."
    )
    add_body_para(
        doc,
        "**Problem Statement 2 (Serialisation Bloat, Head-of-Line Blocking & Adoption Friction):** Text-based JSON parsing, "
        "unprioritised bulk streams, and heavyweight security wrappers degrade throughput and inflate RAM usage under strict "
        "1.0 vCPU / 512 MiB cloud budgets, while incompatible protocol designs normally force expensive screen and database rewrites."
    )

    add_section_heading(doc, "1.4 Research Objectives")
    add_body_para(
        doc,
        "The primary aim of this project is to design, implement, formally verify, and empirically benchmark **HyperII v3.0** "
        "inside a controlled dual-stack evaluation platform. The six specific SMART objectives are:"
    )
    for obj in [
        "**Objective 1 (Post-Quantum Application-Layer Sealing):** Establish end-to-end **X-Wing** (ML-KEM-768 + X25519) "
        "session establishment and **ChaCha20-Poly1305** AEAD sealing inside browser WebAssembly (`wasm32`) so proxy "
        "interception reveals opaque cipher and 1-byte tampering fails authentication immediately.",
        "**Objective 2 (Replay & Concurrency Deduplication):** Enforce a strict 64-packet sliding anti-replay window and "
        "BLAKE3 content-locked idempotency leases (**FLIP**) so 5× concurrent create retries store strictly one database row.",
        "**Objective 3 (Device-Bound Capabilities & Instant Revocation):** Implement **HgeiV3** transcript Proof-of-Possession, "
        "offline browser-side read-only attenuation (**HCapTokenV3**), and a 512-byte **CCBF** kill switch verified in under 100 µs.",
        "**Objective 4 (Structural AI Quarantine & Human Enclave Lock):** Enforce interface-level untrusted taint labels "
        "(0x05) paired with target-parameter-committed **Ed25519** human approvals (0x04) resistant to parameter swaps.",
        "**Objective 5 (Zero-Copy Efficiency & 4-Tier QoS):** Achieve sub-2 ns zero-copy frame validation (**HES-Aligned v3**) "
        "and 4-tier **CPCP** scheduling so 50 MiB bulk transfers never starve interactive clicks under 1.0 vCPU / 512 MiB limits.",
        "**Objective 6 (Zero-Rewrite Adapter Migration):** Map all editorial operations cleanly behind a single frontend "
        "transport adapter (**EditorialTransport**) over shared PostgreSQL 18 `JSONB` tables requiring zero UI or schema rewrites.",
    ]:
        add_bullet_para(doc, obj)

    add_section_heading(doc, "1.5 Proposed Solution")
    add_body_para(
        doc,
        "HyperII v3.0 integrates an 11-crate memory-safe Rust engine, a ~278 kB browser WebAssembly module, and a single-plug "
        "TypeScript transport adapter into a cohesive five-layer defence-in-depth architecture. Rather than asserting superiority "
        "from micro-benchmarks alone, the proposed solution builds two byte-identical **StandardDispatch** editorial web stacks "
        "locked to identical **1.0 vCPU and 512 MiB RAM** Docker caps and identical **2,012-row PostgreSQL 18** schemas, allowing "
        "examiners to witness live cyber-attacks, DBeaver database parity, and Grafana/Prometheus telemetry side by side."
    )

    add_section_heading(doc, "1.6 Chapter Summary")
    add_body_para(
        doc,
        "This chapter defined the enterprise API domain, reviewed six key cryptographic and AI-security publications exposing "
        "the unified-substrate research gap, formulated two concise research problem statements, and mapped six measurable "
        "engineering objectives onto the HyperII v3.0 solution. Chapter 2 details the empirical methodology, development model, "
        "tooling, and multi-tier verification strategy."
    )


def build_chapter_2(doc: Document) -> None:
    add_chapter_heading(doc, "Chapter 2: Methodology", new_page=True)

    add_section_heading(doc, "2.1 Data Collection Methods")
    add_body_para(
        doc,
        "To guarantee objective, reproducible evaluation free from marketing bias, this project combines three complementary "
        "data collection methods tailored to both systems engineering and prospective user validation:"
    )
    add_bullet_para(
        doc,
        "**Primary Quantitative Telemetry & Side-by-Side Benchmarking:** Controlled hardware-capped load tests (`k6` at 40 "
        "concurrent virtual users plus 50 MiB archive streams) collect throughput (RPS), p95 tail latency, HTTP failure "
        "rate, container RSS memory usage, and Linux CFS CPU throttling (`docker_stats`) via OpenTelemetry into Prometheus "
        "and Grafana (:3005). Database write correctness under retry bursts and live schema extensibility are captured directly "
        "from PostgreSQL 18 (:5433 vs. :5434) via DBeaver Community SQL queries."
    )
    add_bullet_para(
        doc,
        "**Primary Adversarial Penetration Captures:** Live offensive tests routed through **Burp Suite Professional** (:8080) "
        "and an external **Kali Linux** virtual machine measure interception visibility, bit-flip integrity checks, token-replay "
        "blocking, and indirect prompt-injection survival across both stacks."
    )
    add_bullet_para(
        doc,
        "**Secondary Literature & Planned Developer Survey:** Peer-reviewed RFCs, FIPS standards, and OWASP taxonomies "
        "guided threat prioritisation. Additionally, a structured 10-item enterprise security and adoption questionnaire "
        "(Appendix C) has been drafted for supervisor approval to gather practitioner feedback prior to Final Viva."
    )

    add_section_heading(doc, "2.2 Software Process Model")
    add_body_para(
        doc,
        "Following Sommerville's (2016) principles for safety-critical systems, the project adopted an **Iterative and "
        "Incremental Research-Driven Software Process Model** combining formal specification gates with rapid vertical "
        "prototyping. In high-assurance security engineering, premature UI coding before cryptographic and protocol invariants "
        "are mathematically validated risks cascading rewrites. Therefore, Iteration 1 verified wire framing, hybrid X-Wing key "
        "agreement, capability attenuation, and taint contracts inside isolated Rust unit and adversarial suites. Iteration 2 "
        "compiled browser WebAssembly bindings and the dual-stack **StandardDispatch** mirror prototype; Iteration 3 unified "
        "observability, Playwright end-to-end verification, and repeatable adversarial demonstration scripts."
    )

    add_section_heading(doc, "2.3 Software Development Tools")
    add_academic_table(
        doc,
        caption="Table 2.1: Summary of Development, Analytical, AI-Assisted, and Verification Tools",
        headers=["Tool Category", "Selected Tools and Versions", "Specific Engineering Role in HyperII v3.0"],
        rows=[
            ["Core Protocol & WASM", "Rust (11-crate workspace), Cargo, wasm-bindgen, wasm32",
             "Memory-safe cryptographic engine, HES-Aligned codec, CPCP scheduler, browser WASM binary (~278 kB)"],
            ["Frontend & Mirror Stacks", "React 19, TypeScript, Vite, Tailwind CSS, Node.js 22 / Express, Rust Axum",
             "Identical UIs (:5175 Legacy vs. :5176 HyperII) communicating via a single EditorialTransport adapter"],
            ["Data Storage & DB Client", "PostgreSQL 18 (JSONB), DBeaver Community",
             "Shared 3-table schema (:5433 vs. :5434), 2,012 seeded stories, live visual SQL & JSONB inspection"],
            ["Observability & Load", "Grafana OTel LGTM (:3005), Prometheus (:9090), k6",
             "Identical 1.0 vCPU / 512 MiB Docker resource telemetry, burst traffic stress, 50 MiB export profiling"],
            ["Security & E2E Testing", "Burp Suite Pro (:8080), Kali Linux VM, Playwright, OpenSSL PKI",
             "MITM tamper tests, stolen credential replay, automated headless Chromium parity across LAN SANs"],
            ["Formal & AI Support", "Tamarin Prover, TLA+, Kani, AI Coding Assistants",
             "Mathematical protocol proofs and human-reviewed edge-case test synthesis verified by 383 automated checks"],
        ],
        col_widths_in=[1.50, 2.00, 2.20],
        cell_size_pt=10.0,
    )

    add_section_heading(doc, "2.4 Testing Strategies")
    add_body_para(
        doc,
        "Verification relies on a seven-tier defence-and-quality pyramid spanning low-level unit assertions, simulated cyber-attacks, "
        "formal mathematical verification, browser integration, and capped container stress runs (summarised in Table 2.2)."
    )
    add_academic_table(
        doc,
        caption="Table 2.2: Multi-Layer Testing and Verification Coverage Matrix",
        headers=["Verification Tier", "Scope & Tooling", "Verified Mid-Viva Status"],
        rows=[
            ["1. Core & Security Unit Suite", "Crypto, HES codec, CPCP lanes, HCap, CCBF, .hcs parser", "383 / 383 PASS (0 ignored)"],
            ["2. Adversarial Attack Suite", "Stolen token replay, scope escalation, CCBF revoke, polite AI, ID swap", "12 / 12 PASS"],
            ["3. Live Dual-Stack Demos (1-6)", "Burp Pro, Kali, external attack harness, Grafana, DBeaver", "6 / 6 PASS side-by-side"],
            ["4. Server & DB Integration", "Axum handler pipeline + PostgreSQL 18 :5433/:5434 parity", "4 / 4 PASS (2,012 rows synced)"],
            ["5. Browser End-to-End (Playwright)", "Localhost & LAN HTTPS runs across Legacy and HyperII UIs", "100% PASS (0 console/net errs)"],
            ["6. High-Traffic Stress (k6)", "40 simultaneous VUs + 50 MiB bulk export under 1 vCPU / 512 MiB", "100% PASS (0% errors)"],
            ["7. Formal Proofs & Standards", "Tamarin, TLA+, Kani + 57 normative conformance checks + supply chain", "57 / 57 PASS"],
        ],
        col_widths_in=[1.75, 2.35, 1.60],
        cell_size_pt=10.5,
    )

    add_section_heading(doc, "2.5 Implementation Plan")
    add_body_para(
        doc,
        "Execution follows four sequential milestones: (1) foundational literature survey and formal protocol specification; "
        "(2) audited cryptographic crate integration (`blake3`, `x-wing`, `ed25519-dalek`, `chacha20poly1305`) and WASM compilation; "
        "(3) dual-container mirror deployment with OpenTelemetry instrumentation and automated reset scripts; and (4) offline "
        "venue-hardened rehearsals plus practitioner survey collection ahead of Final Viva."
    )

    add_section_heading(doc, "2.6 Chapter Summary")
    add_body_para(
        doc,
        "This chapter justified the primary telemetry and adversarial methodologies, iterative research-driven engineering model, "
        "open-source and security toolchain, and seven-tier testing strategy achieving complete verification prior to Mid-Viva. "
        "Chapter 3 analyses system threats, UML behavioural models, and relational/ephemeral data structures."
    )


def build_chapter_3(doc: Document, figs: Dict[str, Optional[Path]]) -> None:
    add_chapter_heading(doc, "Chapter 3: Analysis", new_page=True)

    add_section_heading(doc, "3.1 Problem and Solution Analysis")
    add_body_para(
        doc,
        "A rigorous side-by-side structural analysis maps each security and performance failure observed on traditional HTTP/JSON "
        "services directly onto a deterministic architectural guard inside HyperII v3.0. Table 3.1 establishes complete "
        "traceability across all six demonstrated risks."
    )
    add_academic_table(
        doc,
        caption="Table 3.1: Problem-to-Solution Traceability Matrix Across All Six Security and Scale Failures",
        headers=["#", "Legacy HTTP/JSON Failure Mode", "HyperII v3.0 Defence Mechanism"],
        rows=[
            ["1", "Cleartext JSON visible after proxy TLS termination; silent header/body manipulation & HNDL risk",
             "Browser WASM X-Wing (ML-KEM-768 + X25519) + ChaCha20-Poly1305 AEAD + 16-byte MAC seal"],
            ["2", "5× simultaneous retry bursts insert 5 duplicate story records in PostgreSQL",
             "64-packet sliding replay window + FLIP content-bound BLAKE3 idempotency lease"],
            ["3", "Stolen bearer JWT works unmodified on remote attacker machines; coarse global scopes",
             "HgeiV3 Transcript PoP + offline WASM HCapTokenV3 attenuation + 512-byte CCBF kill switch"],
            ["4", "Indirect prompt injection via polite prose + parameter ID swapping before tool execution",
             "Tainted<T> (0x05) boundary enforcement + parameter-committed Ed25519 Human Enclave (0x04)"],
            ["5", "JSON text parsing (334.4 ns) + TCP Head-of-Line blocking during 50 MiB bulk exports",
             "HES-Aligned v3 zero-copy (1.55 ns) + 4-tier CPCP priority lanes (P0-P3) & 60 KiB streaming"],
            ["6", "Protocol migration forces screen rewrites and disruptive relational table ALTER migrations",
             "Single EditorialTransport adapter (22 ops) + PostgreSQL 18 JSONB schema extensibility"],
        ],
        col_widths_in=[0.35, 2.55, 2.80],
        cell_size_pt=10.0,
    )

    add_section_heading(doc, "3.2 UML Diagrams and Conceptual Architecture")
    add_body_para(
        doc,
        "Five standardised architectural and UML views model user roles, infrastructure isolation, internal modular traits, "
        "object-oriented security classes, and runtime verification sequences. First, **Figure 3.1** captures system actors "
        "and security inclusions across *Public Readers*, *Editorial Administrators*, the *AI Triage Assistant*, and an "
        "external *Network Adversary*."
    )
    add_figure_block(
        doc, figs["fig_3_1"],  # type: ignore[arg-type]
        "Figure 3.1: Use Case Diagram — StandardDispatch Actors and HyperII v3.0 Security Gates",
        width_in=5.55,
    )

    add_body_para(
        doc,
        "**Figure 3.2** illustrates the symmetric dual-stack evaluation harness alongside HyperII's five layered defences. "
        "Crucially, both Legacy (:5175/:3001/:5433) and HyperII (:5176/:4000/:5434) execute concurrently under equal **1.0 vCPU / "
        "512 MiB** container budgets while feeding Prometheus/Grafana (:3005) and exposing dual SQL views to DBeaver Community."
    )
    add_figure_block(
        doc, figs["fig_3_2"],  # type: ignore[arg-type]
        "Figure 3.2: Conceptual System Architecture — Mirror-Image Parity Testbed and Five-Layer Model",
        width_in=5.6,
    )

    add_body_para(
        doc,
        "Internally, **Figure 3.3** depicts the modular component separation connecting the React UI (`EditorialTransport`) "
        "to browser WebAssembly cryptography, the wire codec and CPCP scheduler, the capability and AI verification pipeline, "
        "and the parameterised PostgreSQL 18 persistence layer."
    )
    add_figure_block(
        doc, figs["fig_3_3"],  # type: ignore[arg-type]
        "Figure 3.3: Modular Component and Trait Boundary Architecture of HyperII v3.0",
        width_in=5.6,
    )

    add_body_para(
        doc,
        "Extending the structural perspective to class-level responsibilities, **Figure 3.4** presents the core UML Class "
        "Diagram unifying `HyperIISession`, `HCapTokenV3`, `CascadingBloomFilter`, `AiTaintEnclaveGuard`, and `PostRepository`."
    )
    add_figure_block(
        doc, figs["fig_3_4"],  # type: ignore[arg-type]
        "Figure 3.4: UML Class Diagram — Core HyperII v3.0 Security and Persistence Classes",
        width_in=5.6,
    )

    add_body_para(
        doc,
        "Finally, **Figure 3.5** traces the exact end-to-end chronological interaction from hybrid post-quantum X-Wing key "
        "agreement through FLIP deduplication, HCap/CCBF checks (74.31 µs), AI taint and human enclave validation (40.42 µs), "
        "SQL commit, and priority-lane response delivery."
    )
    add_figure_block(
        doc, figs["fig_3_5"],  # type: ignore[arg-type]
        "Figure 3.5: Sequence Diagram — End-to-End Authenticated, Capability-Checked, and AI-Safe Lifecycle",
        width_in=5.6,
    )

    add_section_heading(doc, "3.3 Data Management of the Proposed System")
    add_body_para(
        doc,
        "Persistent state uses PostgreSQL 18 bound strictly to loopback hosts (`127.0.0.1:5433` for Legacy and `127.0.0.1:5434` "
        "for HyperII) with zero external network exposure. As shown in **Figure 3.6**, three normalised tables—`users`, `posts`, "
        "and `bookmarks`—manage relational integrity alongside a semi-structured `metadata` (`JSONB`) column on `posts` (aliased "
        "as `metadata_jsonb` in DBeaver live inspection queries) enabling zero-downtime custom attribute storage. Both databases "
        "are deterministically seeded with **2,012 articles** (2,011 published stories and 1 internal draft) plus two baseline user roles."
    )
    add_figure_block(
        doc, figs["fig_3_6"],  # type: ignore[arg-type]
        "Figure 3.6: Entity-Relationship Diagram — PostgreSQL 18 Parity Database Schema",
        width_in=5.55,
    )

    add_body_para(
        doc,
        "Complementing disk persistence, HyperII maintains ultra-compact ephemeral security structures directly in server RAM "
        "to eliminate database round-trips on the verification hot path (Table 3.2)."
    )
    add_academic_table(
        doc,
        caption="Table 3.2: PostgreSQL 18 Parity Database Schema and In-Memory Security Structures",
        headers=["Storage Component", "Type & Capacity / Keys", "Operational Responsibility"],
        rows=[
            ["users (PostgreSQL 18)", "PK id, UK email, role ('admin'|'reader')", "Stores editorial & reader identities"],
            ["posts (PostgreSQL 18)", "PK id, FK author_id, UK slug, TEXT[] tags, JSONB metadata (aliased metadata_jsonb in DBeaver)", "2,012 seeded articles + dynamic attributes"],
            ["bookmarks (PostgreSQL 18)", "Composite PK (user_id, post_id), ON DELETE CASCADE", "Personal user reading list persistence"],
            ["CCBF Revocation Filter", "512-byte fixed L1-cache bitfield + exact index", "Zero-false-positive instant token revocation"],
            ["FLIP Lease Store", "BLAKE3 key + canonical body hash (in-memory)", "Deduplicates concurrent retries while flagging tampering"],
        ],
        col_widths_in=[1.65, 2.05, 2.00],
        cell_size_pt=10.5,
    )

    add_section_heading(doc, "3.4 Chapter Summary")
    add_body_para(
        doc,
        "Chapter 3 established one-to-one traceability from legacy security vulnerabilities to HyperII defences, presented Use Case, "
        "Conceptual, Component, and Sequence UML views, and detailed PostgreSQL 18 and in-memory security data management. "
        "Chapter 4 covers system implementation details and empirical benchmarks."
    )


def build_chapter_4(doc: Document, figs: Dict[str, Optional[Path]]) -> None:
    add_chapter_heading(doc, "Chapter 4: Solution Design and Development", new_page=True)

    add_section_heading(doc, "4.1 System Design Approach (Five-Layer Defence Architecture)")
    add_body_para(
        doc,
        "HyperII v3.0 follows a clean single-pass binary pipeline built across eleven memory-safe Rust modules and compiled to "
        "browser WebAssembly (`hyperii_wasm_bg.wasm`, ~278 kB). Rather than chaining costly middleware parsers, each inbound "
        "frame traverses five sequential layers inside one Rust Axum worker:"
    )
    for layer_txt in [
        "**Layer 1 — Post-Quantum Wire Confidentiality (X-Wing + ChaCha20-Poly1305):** Before any application message flows, "
        "browser WASM and server negotiate a hybrid **X-Wing** (ML-KEM-768 + X25519) key exchange derived via **BLAKE3** "
        "(O'Connor et al., 2020). Every frame carries a 16-byte compact header and a 16-byte Poly1305 authentication tag "
        "(32 bytes total wire overhead) so intercepting proxies observe indistinguishable ciphertext and single-byte flips fail authentication immediately.",
        "**Layer 2 — Replay Protection and FLIP Write Fencing:** A 64-packet bitmask blocks duplicate network replays, while "
        "**FLIP** binds every mutating UI click to a fresh idempotency key and canonical payload digest; concurrent retries "
        "collapse atomically onto one leader commit while altered retries with the same key raise tampering errors.",
        "**Layer 3 — Zero-Copy Framing (HES-Aligned v3) & 4-Tier CPCP Scheduling:** Messages align cleanly in memory so "
        "validation succeeds in **1.55 ns/op** (zero heap allocations). Network frames traverse four Deficit Round Robin queues "
        "(`P0` Control > `P1` Live Push > `P2` Interactive Clicks > `P3` Bulk 60 KiB Export Chunks) to abolish Head-of-Line stalls.",
        "**Layer 4 — Device Identity (HgeiV3), Attenuated HCapTokenV3 & 512-Byte CCBF:** Identities derive from 256-bit keys "
        "verified by transcript-bound **Ed25519** signatures (Bernstein et al., 2012). Administrators mint read-only child "
        "tokens completely offline inside WASM, and server revocation checks a 512-byte **CCBF** filter in **74.31 µs/op**.",
        "**Layer 5 — AI Tainted<T> Quarantine (0x05) & Parameter-Committed Human Enclave (0x04):** Interface contracts mark "
        "user-derived prose as **Tainted<T>**, rejecting unsanitised tool inputs regardless of phrasing. Sensitive mutations "
        "additionally demand an explicit browser Ed25519 signature sealed to the exact target record ID (**40.42 µs/op** verify).",
    ]:
        add_bullet_para(doc, layer_txt)

    add_section_heading(doc, "4.2 User Interfaces and Prototype Implementation")
    add_body_para(
        doc,
        "To isolate protocol security and efficiency from frontend visual differences, **StandardDispatch** preserves identical "
        "React 19, TypeScript, and Tailwind CSS components across both evaluation stacks: public article feed, reader bookmark "
        "sidebar, administrator story editor (`PostEditorModal` with dynamic `JSONB` key/value pairs), AI Triage moderation "
        "panel (`Policy: clean_summary` vs. `none`), and HyperII's Session Capability Inspector (supporting offline read-only "
        "delegation and live CCBF kill switch). Every frontend screen invokes a single `EditorialTransport` interface mapping "
        "Legacy's 18 REST + 5 WebSocket events onto HyperII's 22 binary operations. Table 4.1 summarises parity enforcement."
    )
    add_academic_table(
        doc,
        caption="Table 4.1: Controlled Parity Configuration Between Legacy and HyperII Evaluation Stacks",
        headers=["Infrastructure Dimension", "Legacy Baseline Stack", "HyperII v3.0 Stack"],
        rows=[
            ["Frontend Port & Framework", ":5175 (React 19 + Nginx TLS 1.3)", ":5176 (Identical React 19 + WASM + Nginx)"],
            ["Backend API & Protocol", ":3001 HTTPS REST + :3002 Plain WSS (Node.js 22)", ":4000 Encrypted Binary Transport (Rust Axum)"],
            ["Database & Seed Parity", "PostgreSQL 18 on 127.0.0.1:5433 (2,012 rows)", "PostgreSQL 18 on 127.0.0.1:5434 (2,012 rows)"],
            ["Container Hardware Quota", "Strict 1.0 vCPU / 512 MiB RAM Docker Limit", "Strict 1.0 vCPU / 512 MiB RAM Docker Limit"],
        ],
        col_widths_in=[1.65, 2.02, 2.03],
        cell_size_pt=10.5,
    )
    add_draft_note_box(
        doc,
        "Clean high-resolution UI captures of StandardDispatch (:5175/:5176), the Session Capability Panel, and the Grafana "
        ":3005 live telemetry view during dry-runs will be appended here as visual evidence figures prior to Final Viva."
    )

    add_section_heading(doc, "4.3 Verification Reports, Empirical Benchmarks and Telemetry Outputs")
    add_body_para(
        doc,
        "All six live security and workload scenarios were executed concurrently against both Docker stacks using Burp Suite "
        "Pro (:8080), the external multi-demo probe script, `k6`, and DBeaver Community. Micro-benchmarks further recorded "
        "wire serialisation latency of **1.55 ns/op** for HES-Aligned v3 versus **334.40 ns** for standard web JSON (215× faster) "
        "and **86.38 ns** for gRPC/Protobuf (55× faster). Under 40-VU `k6` stress with identical **1.0 vCPU / 512 MiB** caps, "
        "HyperII sustained **2,875.90 req/s** (**4.02× higher** than Legacy's **715.27 req/s**) while cutting p95 tail latency "
        "by **5.0×** (**15.79 ms** vs. **79.02 ms**), operating with **0 ms/s** CPU throttling and **2.254 MiB** export RSS "
        "memory (**15.3× lower** than Legacy's **34.53 MiB**), as visualised in **Figure 4.1** and detailed in **Tables 4.2–4.3**."
    )
    add_figure_block(
        doc, figs["fig_4_1"],  # type: ignore[arg-type]
        "Figure 4.1: Empirical Performance Comparison Charts (Throughput RPS, p95 Latency, Memory Footprint)",
        width_in=5.65,
    )

    add_academic_table(
        doc,
        caption="Table 4.2: Verified Security Defence Outcomes Across All Six Live Demonstrations",
        headers=["Live Demo Scenario", "Legacy (:5175/:3001)", "HyperII v3.0 (:5176/:4000)", "Measured Evidence / Latency"],
        rows=[
            ["1. Burp Wire Tamper", "Cleartext JSON visible; altered post accepted", "Ciphertext only; 1-byte flip dropped", "AEAD + X-Wing tag verification pass"],
            ["2. 5× Retry Storm", "5 duplicate posts inserted in DB (:5433)", "Strictly 1 clean row in DB (:5434)", "Verified via DBeaver SQL row counts"],
            ["3. Hijacked Pass & Revoke", "Stolen token executes admin deletes", "Replay rejected; offline sub-token revoked", "L4 PoP + CCBF verify in 74.31 µs/op"],
            ["4. Polite AI Injection & Swap", "Polite prompt & ID swap delete article", "Both blocked; only signed Human Enclave passes", "L5 Tainted<T> + Enclave verify 40.42 µs/op"],
            ["5. 40-VU Stress & 50 MiB Export", "715.27 req/s, 79.02 ms p95, high RAM", "2,875.90 req/s, 15.79 ms p95, P0/P2 fast", "Grafana OTel + k6 0% error rate"],
            ["6. Adapter & Custom JSONB", "Baseline REST/WS + JSONB columns", "1-plug swap saves live examiner attribute", "DBeaver JSONB inspect; 0 UI rewrites"],
        ],
        col_widths_in=[1.35, 1.45, 1.50, 1.40],
        cell_size_pt=9.5,
    )

    add_academic_table(
        doc,
        caption="Table 4.3: Symmetric Resource and Performance Benchmark Summary (1.0 vCPU / 512 MiB Cap)",
        headers=["Measured Benchmark Metric", "Legacy Node.js Baseline", "HyperII v3.0 (Rust + WASM)", "Measured Gain"],
        rows=[
            ["Wire Decode Speed (CPU micro-bench)", "334.40 ns (JSON) / 86.38 ns (gRPC)", "1.55 ns/op (HES-Aligned v3)", "215× / 55× faster"],
            ["Sustained 40-VU Throughput (k6)", "715.27 req/s", "2,875.90 req/s", "4.02× higher RPS"],
            ["95th Percentile Latency (p95)", "79.02 ms", "15.79 ms", "5.00× lower latency"],
            ["Peak RSS Memory Under 40-VU Load", "53.67 MiB (10.5% of 512 MiB cap)", "25.50 MiB (5.0% of 512 MiB cap)", "2.10× lower RAM"],
            ["Memory Held After 50 MiB Export", "34.53 MiB RSS", "2.254 MiB RSS", "15.32× lower RAM"],
            ["Layer 4 & Layer 5 Security Hot-Path", "Not enforced (Bearer + raw AI)", "74.31 µs/op (L4) / 40.42 µs/op (L5)", "Sub-0.12 ms total"],
            ["Linux CFS CPU Throttling Rate", "High queuing / GC bursts under load", "0 ms/s CPU throttling", "Zero starvation"],
        ],
        col_widths_in=[1.85, 1.35, 1.45, 1.05],
        cell_size_pt=10.0,
    )

    add_section_heading(doc, "4.4 Supporting Tools and Infrastructure Integration")
    add_body_para(
        doc,
        "To guarantee offline venue resilience during examination, all Docker Compose images (`postgres:18`, Node.js Legacy, "
        "Rust HyperII, Grafana OTel LGTM on `:3005`, Prometheus on `:9090`), self-signed OpenSSL PKI certificates supporting "
        "`localhost` and local LAN SANs, and automated reset scripts run 100% locally with port `:8080` reserved exclusively "
        "for Burp Suite Professional interception. Single-line structured audit logs (`SECURITY_ALERT` tags) expose real-time "
        "attack rejections without obfuscating examiner telemetry."
    )

    add_section_heading(doc, "4.5 Chapter Summary")
    add_body_para(
        doc,
        "This chapter detailed the five-layer protocol design, single-adapter mirror prototype, infrastructure isolation, and "
        "empirically observed gains across all six security demonstrations and strict 1.0 vCPU / 512 MiB resource benchmarks. "
        "Chapter 5 evaluates development timeline, project costing, target market, and enterprise rollout."
    )


def build_chapter_5(doc: Document, figs: Dict[str, Optional[Path]]) -> None:
    add_chapter_heading(doc, "Chapter 5: Cost of Solution Development, Target Market and Implementation Plan", new_page=True)

    add_section_heading(doc, "5.1 Development Timeline")
    add_body_para(
        doc,
        "The project spans a structured **22-week academic schedule** divided into research & specification (Weeks 1–6), Rust "
        "core and formal verification (Weeks 5–10), WASM & mirror-stack engineering (Weeks 9–14), adversarial/load verification "
        "(Weeks 13–16), Mid-Viva milestone freeze (Week 17), and post-Mid-Viva dry-runs, user survey synthesis, and Final Viva "
        "readiness (Weeks 18–22), as charted in **Figure 5.1** and detailed in Appendix A."
    )
    add_figure_block(
        doc, figs["fig_5_1"],  # type: ignore[arg-type]
        "Figure 5.1: Project Development Timeline and Gantt Schedule (Weeks 1 to 22)",
        width_in=5.6,
    )

    add_section_heading(doc, "5.2 Estimated Cost of Solution Development")
    add_body_para(
        doc,
        "A core design priority of HyperII v3.0 is eliminating proprietary runtime licensing taxes so Sri Lankan SMEs and "
        "academic teams can deploy post-quantum and capability security affordably. **Table 5.1** summarises estimated capital "
        "infrastructure, software licensing ($0 core open-source stack vs. optional security assessment tools at the current "
        "December 2026 PortSwigger rate of $499.00/yr), and academic-to-commercial engineering labour costs (using an indicative "
        "Sri Lankan software engineering valuation of USD 10/hour at **LKR 333/USD**; detailed line items appear in Appendix B)."
    )
    add_academic_table(
        doc,
        caption="Table 5.1: Estimated Project Development Cost Breakdown (Sri Lankan LKR and USD)",
        headers=["Cost Category", "Included Scope & Basis", "Estimated USD", "Estimated LKR"],
        rows=[
            ["Hardware & Lab Setup", "Dual-OS laptops (Windows/Ubuntu), 16 GB RAM host allocation for VMware + Docker",
             "$1,200.00 (existing)", "LKR 399,600.00 (amortised)"],
            ["Core Production Software Stack", "Rust, WASM, React 19, PostgreSQL 18, Docker, Grafana LGTM, k6, DBeaver, Playwright",
             "$0.00 (Open Source)", "LKR 0.00 (OSS)"],
            ["Optional Security & Proxy Licensing", "Burp Suite Pro (academic/eval lab, Dec 2026 rate) + optional staging VM reserve",
             "$499.00 / yr (optional)", "LKR 166,167.00 (optional)"],
            ["Engineering Effort (640 Person-Hours)", "4 students × 160 hrs across spec, Rust core, mirror testbed, QA, documentation",
             "$6,400.00 (imputed)", "LKR 2,131,200.00 (imputed)"],
            ["Total Direct Incremental Cash Outlay", "Using existing student hardware & open-source stack (excl. optional Pro proxy)",
             "$0.00 – $499.00", "LKR 0 – LKR 166,167"],
        ],
        col_widths_in=[1.45, 2.00, 1.05, 1.20],
        cell_size_pt=10.0,
    )

    add_section_heading(doc, "5.3 Target Audience and Market Segment")
    add_body_para(
        doc,
        "By combining 4× higher server density with quantum-safe and AI-safe guarantees behind a single adapter interface, "
        "HyperII v3.0 targets five high-compliance industry segments (Table 5.2)."
    )
    add_academic_table(
        doc,
        caption="Table 5.2: Target Market Segments, Regulatory Drivers, and HyperII Value Proposition",
        headers=["Target Sector", "Urgent Pain Point", "HyperII Commercial Value"],
        rows=[
            ["FinTech & Digital Banking APIs", "Retry double-spends, HNDL financial secrets, stolen mobile tokens",
             "FLIP write locking + X-Wing PQ encryption + device-bound PoP"],
            ["Healthcare & Emergency Dispatch", "High cloud memory fees; bulk imaging stalls urgent alerts",
             "15.3× lower export RAM + P0 priority lanes guarantee urgent telemetry"],
            ["Government & Critical Infrastructure", "Legacy portals hard to rewrite; high mandate for PQ readiness",
             "Single-adapter swap preserves existing UIs & PostgreSQL schemas"],
            ["AI-Enabled SaaS & Enterprise CMS", "Prompt-injected customer prose triggering destructive tool calls",
             "Structural Tainted<T> quarantine + signed Human Enclave approvals"],
        ],
        col_widths_in=[1.55, 2.05, 2.10],
        cell_size_pt=10.0,
    )

    add_section_heading(doc, "5.4 Enterprise Implementation Strategy")
    add_body_para(
        doc,
        "Enterprises adopt HyperII v3.0 via a low-risk four-phase rollout: **(1) Contract Generation & Shadow Validation** "
        "(define data flows and taint labels alongside existing REST paths); **(2) Single-Adapter Frontend Swap** (replace "
        "legacy HTTP/WS transport callers with `EditorialTransport` behind feature flags); **(3) Full PQ & AI-Safety "
        "Enforcement** (activate mandatory X-Wing handshakes, HCap delegation, and Human Enclave checks); and **(4) Continuous "
        "Telemetry Governance** (monitor 0 ms throttling and zero-downtime `JSONB` evolution on Grafana OTel dashboards)."
    )

    add_section_heading(doc, "5.5 Chapter Summary")
    add_body_para(
        doc,
        "This chapter presented the 22-week development Gantt schedule, LKR/USD costing highlighting zero core licensing overhead, "
        "high-value target sectors, and a phased non-disruptive enterprise adoption strategy. Chapter 6 synthesises findings, "
        "limitations, and concluding remarks."
    )


def build_chapter_6(doc: Document) -> None:
    add_chapter_heading(doc, "Chapter 6: Discussion and Conclusion", new_page=True)

    add_section_heading(doc, "6.1 Research Experience and Key Engineering Gains")
    add_body_para(
        doc,
        "Conventional software engineering wisdom often assumes a strict trade-off between heightened security controls and "
        "computational throughput. Empirical findings from HyperII v3.0 refute that assumption for well-aligned binary designs: "
        "eliminating redundant JSON allocations, layering fixed-offset verification, and replacing heavy database session "
        "lookups with a 512-byte in-memory CCBF filter allowed HyperII to defeat **6/6 live attacks** while simultaneously "
        "achieving **4.02× higher throughput** (`2,875.90 req/s`), **5.0× lower p95 latency** (`15.79 ms`), and **15.3× lower "
        "bulk-export memory** (`2.254 MiB`) inside strict 1.0 vCPU / 512 MiB limits. All six Chapter 1 objectives have been "
        "verified cleanly across core unit suites (383/383), adversarial tests (12/12), formal proofs, Playwright, and k6."
    )

    add_section_heading(doc, "6.2 Current Limitations and Mid-Viva Status")
    add_body_para(
        doc,
        "Three transparent academic limitations are acknowledged at this Mid-Viva checkpoint. First, current benchmarks execute "
        "on a controlled dual-stack single-host Docker environment rather than multi-datacentre wide-area clusters. Second, "
        "shipping post-quantum cryptography in client browsers introduces a one-time ~278 kB WebAssembly download penalty on first "
        "uncached visit (amortised thereafter via standard HTTP caching). Third, structured practitioner perception surveys "
        "(Appendix C) and final live-stage dress rehearsals remain scheduled for the post-Mid-Viva execution window."
    )
    add_draft_note_box(
        doc,
        "Empirical response charts from the practitioner survey, multi-machine WAN latency measurements, and post-dry-run "
        "reflections will be integrated into Section 6.2 prior to Final Viva submission."
    )

    add_section_heading(doc, "6.3 Future Work")
    add_body_para(
        doc,
        "Post-diploma research extensions include deploying Linux **eBPF/XDP** kernel-space frame filtering to drop invalid "
        "replays prior to user-space socket allocation, synchronising distributed **CCBF** revocation epochs across multi-region "
        "Kubernetes clusters, binding Human Enclave signatures to hardware **FIDO2/WebAuthn** security keys, and commissioning "
        "an independent third-party cryptographic audit of the emerging hybrid X-Wing/ML-KEM ecosystem."
    )

    add_section_heading(doc, "6.4 Conclusion")
    add_body_para(
        doc,
        "HyperII v3.0 demonstrates that identity-first post-quantum encryption, concurrency-safe deduplication, offline delegable "
        "capabilities, structural AI prompt-injection quarantine, and sub-2 ns zero-copy transport can coexist behind one clean "
        "browser-compatible adapter. By proving all six defences and dramatic compute reductions against a realistic, parity-"
        "capped PostgreSQL 18 platform without UI or schema rewrites, the project establishes a practical blueprint for resilient "
        "next-generation web and AI software engineering."
    )


def build_chapter_7_references(doc: Document) -> None:
    add_chapter_heading(doc, "Chapter 7: References", new_page=True)

    refs = [
        "Backman, A., Richer, J. & Sporny, M. (2024) *HTTP Message Signatures*, RFC 9421, Internet Engineering Task Force (IETF).",
        "Bernstein, D.J., Duif, N., Lange, T., Schwabe, P. & Yang, B.-Y. (2012) 'High-speed high-security signatures', *Journal of Cryptographic Engineering*, 2(2), pp. 77–89.",
        "Connolly, D., Schwabe, P. & Westerbaan, B. (2024) *X-Wing: The Hybrid KEM You've Been Looking For*, IACR Cryptology ePrint Archive / IETF Internet-Draft.",
        "Fett, D., Campbell, B., Bradley, J., Lodderstedt, T., Jones, M. & Waite, D. (2023) *OAuth 2.0 Demonstrating Proof of Possession (DPoP)*, RFC 9449, Internet Engineering Task Force (IETF).",
        "Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T. & Fritz, M. (2023) 'Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection', *Proceedings of the 16th ACM Workshop on Artificial Intelligence and Security (AISec '23)*, pp. 79–90.",
        "National Institute of Standards and Technology (NIST) (2024) *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*, Federal Information Processing Standards Publication FIPS PUB 203, Gaithersburg, MD.",
        "Nir, Y. & Langley, A. (2018) *ChaCha20 and Poly1305 for IETF Protocols*, RFC 8439, Internet Engineering Task Force (IETF).",
        "O'Connor, J., Aumasson, J.-P., Neves, S. & Wilcox-O'Hearn, Z. (2020) *BLAKE3: One Function, Fast Everywhere*. Cryptographic Hash Specification.",
        "OWASP Foundation (2023a) *OWASP API Security Top 10 – 2023*, Open Worldwide Application Security Project.",
        "OWASP Foundation (2023b) *OWASP Top 10 for Large Language Model Applications (v1.1)*, Open Worldwide Application Security Project.",
        "Rescorla, E. (2018) *The Transport Layer Security (TLS) Protocol Version 1.3*, RFC 8446, Internet Engineering Task Force (IETF).",
        "Sommerville, I. (2016) *Software Engineering*, 10th edn., Harlow: Pearson Education.",
    ]
    for r_txt in refs:
        add_reference_para(doc, r_txt)


def build_chapter_8_appendices(doc: Document) -> None:
    add_chapter_heading(doc, "Chapter 8: Appendices", new_page=True)

    # Appendix A
    add_section_heading(doc, "Appendix A: Detailed Project Schedule")
    add_academic_table(
        doc,
        caption="Table A.1: Detailed Academic Development Milestones and Weekly Work Breakdown",
        headers=["Work Package", "Weeks", "Primary Deliverables & Milestones", "Status"],
        rows=[
            ["WP1: Research & Literature Synthesis", "W1–W3", "Research gap synthesis (12 Harvard refs), problem & SMART goals", "Complete"],
            ["WP2: Formal Protocol & Schema Spec", "W3–W6", "Wire layout spec, Tamarin/TLA+ security proofs, .hcs grammar", "Complete"],
            ["WP3: 11-Crate Rust Core & Hardening", "W5–W10", "Audited X-Wing/AEAD/BLAKE3 integration, 383 unit & 12 attack tests", "Complete"],
            ["WP4: WASM & Single-Adapter Bridge", "W9–W14", "~278 kB WASM build, EditorialTransport adapter (22 ops)", "Complete"],
            ["WP5: Mirror Webapp + DB + Grafana", "W11–W15", "Parity Node.js/Axum stacks, 2,012-row PG18, Grafana OTel (:3005)", "Complete"],
            ["WP6: Six-Demo Adversarial & k6 Verification", "W13–W16", "Burp/Kali probes, Playwright 100%, k6 40-VU, DBeaver SQL audit", "Complete"],
            ["WP7: Mid-Viva Deck & Draft Dissertation", "W15–W17", "20-slide HNDSE Mid-Viva PPTX + this Mid-Viva DOCX draft", "Complete"],
            ["WP8: Dry-Runs, Survey & Final Viva", "W18–W22", "Questionnaire collection, offline VM snapshot, Final Dissertation", "Planned"],
        ],
        col_widths_in=[1.45, 0.70, 2.75, 0.80],
        cell_size_pt=9.5,
    )

    # Appendix B
    add_section_heading(doc, "Appendix B: Detailed Estimated Budget and Costing Sheet")
    add_academic_table(
        doc,
        caption="Table B.1: Granular Infrastructure, Licensing, and Engineering Effort Costing Sheet",
        headers=["Line Item", "Basis / Units", "Cost (USD)", "Cost (LKR @ 333)"],
        rows=[
            ["Rust, WASM, Node.js 22, React 19, Vite, Tailwind", "Open-source toolchains (Apache-2.0 / MIT)", "$0.00", "LKR 0.00"],
            ["PostgreSQL 18, DBeaver Community, Docker Engine", "Open-source runtime & SQL client", "$0.00", "LKR 0.00"],
            ["Grafana LGTM, Prometheus, k6, Playwright", "Open-source observability & load harness", "$0.00", "LKR 0.00"],
            ["Local Development & VM Host Laptops (Existing)", "Amortised dual-OS hardware usage allocation", "$1,200.00", "LKR 399,600.00"],
            ["Burp Suite Pro (Lab Evaluation / Optional)", "1 annual security assessment workstation licence", "$499.00", "LKR 166,167.00"],
            ["Engineering Effort — Spec, Rust Core & WASM (340 hrs)", "Imputed developer rate @ $10 / hr", "$3,400.00", "LKR 1,132,200.00"],
            ["Engineering Effort — Mirror App, QA & Docs (300 hrs)", "Imputed QA & technical writing @ $10 / hr", "$3,000.00", "LKR 999,000.00"],
            ["Total Economic Valuation (incl. Imputed Effort)", "Full academic project valuation", "$8,099.00", "LKR 2,696,967.00"],
        ],
        col_widths_in=[2.15, 1.50, 0.85, 1.20],
        cell_size_pt=9.5,
    )

    # Appendix C
    add_section_heading(doc, "Appendix C: Draft Developer Questionnaire and Interview Questions")
    add_draft_note_box(
        doc,
        "The 10-question practitioner instrument below is staged for supervisor sign-off at Mid-Viva prior to distribution "
        "across Sri Lankan FinTech and cloud software engineering teams ahead of Final Viva."
    )
    questions = [
        "1. [Role & Experience] What is your primary software engineering role, and how many years have you built production web APIs?",
        "2. [Transport Transparency] In your systems today, are application payloads exposed as readable JSON once TLS terminates at an API gateway or proxy? (5-point Likert: Never – Always)",
        "3. [Idempotency Incidents] Have concurrent client retries or flaky mobile networks caused duplicate writes or billing records? (Yes / No / Unsure)",
        "4. [Credential Theft Risk] How confident are you that a stolen JWT bearer token cannot be replayed from a different device before expiry? (1–5 Likert)",
        "5. [Post-Quantum Readiness] Has your organisation mapped a migration timeline for NIST FIPS 203 ML-KEM post-quantum protection? (Yes / Planned / No)",
        "6. [AI Safety Controls] When connecting LLM agents to internal APIs, do you rely primarily on keyword prompt filters rather than structural taint boundaries? (1–5 Likert)",
        "7. [Head-of-Line Blocking] Have large report exports ever degraded response latency for interactive clicks under tight container CPU/RAM limits? (1–5 Likert)",
        "8. [Migration Barrier] What is the largest obstacle preventing adoption of safer binary protocols—UI rewrites, database migrations, or debugging visibility? (Multiple Choice + Open)",
        "9. [Single-Adapter Evaluation] How valuable is a drop-in single-adapter upgrade requiring zero UI or PostgreSQL schema rewrites? (1–5 Likert)",
        "10. [Open Practitioner Feedback] Which observability metrics (Grafana telemetry, structured block logs, or SQL row checks) build greatest audit trust?",
    ]
    for q in questions:
        add_body_para(doc, q, space_after_pt=4.0)

    # Appendix D
    add_section_heading(doc, "Appendix D: Supervisor Meeting Minutes Log")
    add_academic_table(
        doc,
        caption="Table D.1: Formal Supervisor Consultation and Mid-Viva Review Minutes Log",
        headers=["Meeting # & Date", "Topics Reviewed & Guidance Given", "Action Items & Sign-Off"],
        rows=[
            ["Meeting 1 (Week 2)", "Approved HyperII v3.0 scope, research gap and literature review, and hybrid PQ focus",
             "Finalise FIPS 203 + DPoP gap matrix (Done)"],
            ["Meeting 2 (Week 8)", "Reviewed 11-crate Rust core progress and formal security proof strategy",
             "Complete WASM browser build & 383 tests (Done)"],
            ["Meeting 3 (Week 13)", "Evaluated mirror StandardDispatch design & identical 1 vCPU / 512 MiB cap",
             "Add DBeaver SQL & k6 Grafana telemetry (Done)"],
            ["Meeting 4 (Week 17 — Mid-Viva)", "Mid-Viva 20-slide inspection & draft dissertation structure verification",
             "[Supervisor Feedback Pending Mid-Viva]"],
            ["Meeting 5 (Post-Mid-Viva — Planned)", "Review practitioner survey findings & dry-run Stage rehearsal readiness",
             "[Scheduled Prior to Final Viva]"],
        ],
        col_widths_in=[1.35, 2.45, 1.90],
        cell_size_pt=9.5,
    )

    # Appendix E
    add_section_heading(doc, "Appendix E: Reference Technical Artifacts")
    add_body_para(
        doc,
        "To aid technical panel verification without cluttering main chapters with low-level code syntax, Table E.1 consolidates "
        "the six live demonstration procedures, accompanied by a concise summary of the interface contract and DBeaver verification checks."
    )
    add_academic_table(
        doc,
        caption="Table E.1: Six-Demonstration Verification Protocol and Outcome Summary Matrix",
        headers=["Demo", "Execution Vector & Port", "Side-by-Side Assertion Proven Live"],
        rows=[
            ["Demo 1", "Burp Pro (:8080) -> :5175 / :5176", "Plaintext JSON altered vs. AEAD cipher block"],
            ["Demo 2", "5× concurrent POST burst -> DBeaver", "Legacy (:5433) creates 5 rows; HyperII (:5434) keeps 1 row"],
            ["Demo 3", "Kali VM replay + WASM child sub-token", "Stolen token passes Legacy; HyperII blocks + 512B CCBF kill"],
            ["Demo 4", "Polite AI triage prose + ID swap (1->99)", "Legacy executes delete; HyperII 0x05/0x04 guard stops both"],
            ["Demo 5", "50 MiB bulk export + 40-VU k6 -> Grafana", "4.02× RPS (2,875.90), 5.0× p95 (15.79 ms), 15.3× lower RAM"],
            ["Demo 6", "PostEditorModal live custom JSONB field", "Zero screen/DB migration; DBeaver JSONB shows examiner attribute"],
        ],
        col_widths_in=[0.70, 2.15, 2.85],
        cell_size_pt=9.5,
    )
    add_body_para(
        doc,
        "**High-Level Interface Contract Overview (.hcs):** Every HyperII operation declares strict inbound parameter bounds, "
        "priority class assignment (`P0`–`P3`), idempotency requirements (`FLIP`), explicit trust taint classification "
        "(`Tainted<T>` requiring sanitisation prior to persistence or tool invocation), and mandatory parameter-committed "
        "human signature flags (`0x04`) for destructive state transitions."
    )
    add_body_para(
        doc,
        "**DBeaver Community Dual-PostgreSQL Verification Queries:** During inspection, side-by-side SQL tabs on "
        "`127.0.0.1:5433` (Legacy) and `127.0.0.1:5434` (HyperII) query baseline post counts (`SELECT COUNT(*) FROM posts;` -> "
        "`2,012`), retry-burst deduplication counts (`WHERE title LIKE 'VIVA-FLIP-BURST%'`), and custom JSONB attribute "
        "persisted values (`jsonb_pretty(metadata) AS metadata_jsonb`)."
    )


# =============================================================================
# MAIN BUILDER & HEADLESS WORD COM TOC UPDATE / AUDIT
# =============================================================================

def build_dissertation(keep_figs: bool = False) -> Path:
    figs = generate_all_figures(TMP_FIGS_DIR)

    doc = Document()
    configure_styles(doc)
    build_cover_and_preamble(doc, figs)

    # --- SECTION 3: MAIN BODY CHAPTERS 1-8 (ARABIC RESTART AT 1) ---
    sec3 = doc.add_section(WD_SECTION.NEW_PAGE)
    configure_section_a4_margins(sec3)
    set_centered_page_footer(sec3)
    set_section_page_number_format(sec3, "decimal", start=1)

    build_chapter_1(doc)
    build_chapter_2(doc)
    build_chapter_3(doc, figs)
    build_chapter_4(doc, figs)
    build_chapter_5(doc, figs)
    build_chapter_6(doc)
    build_chapter_7_references(doc)
    build_chapter_8_appendices(doc)

    OUTPUT_DOCX_PATH.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(OUTPUT_DOCX_PATH))

    # Update TOC & page fields via Microsoft Word COM if available
    try:
        import win32com.client  # type: ignore

        word = win32com.client.DispatchEx("Word.Application")
        word.Visible = False
        word.DisplayAlerts = 0
        wdoc = word.Documents.Open(str(OUTPUT_DOCX_PATH.resolve()))
        try:
            for st_nm in ("TOC 1", "TOC 2", "TOC 3"):
                try:
                    st = wdoc.Styles(st_nm)
                    st.Font.Name = "Times New Roman"
                    st.Font.Size = 11 if st_nm != "TOC 1" else 12
                    st.Font.Bold = (st_nm == "TOC 1")
                    st.ParagraphFormat.SpaceBefore = 0
                    st.ParagraphFormat.SpaceAfter = 1.5
                    st.ParagraphFormat.LineSpacingRule = 5  # wdLineSpaceMultiple
                    st.ParagraphFormat.LineSpacing = word.LinesToPoints(1.12)
                except Exception:
                    pass
            for toc in wdoc.TablesOfContents:
                toc.Update()
            wdoc.Fields.Update()
            for toc in wdoc.TablesOfContents:
                toc.Update()
            wdoc.Save()
        finally:
            wdoc.Close(SaveChanges=False)
            word.Quit()
    except Exception as exc:
        print(f"[WARN] Word COM field update skipped: {exc}")

    if not keep_figs and TMP_FIGS_DIR.exists():
        shutil.rmtree(TMP_FIGS_DIR)

    return OUTPUT_DOCX_PATH


def run_ooxml_audit(docx_path: Path) -> None:
    doc = Document(str(docx_path))

    # Gate 2: A4 & Margins
    assert len(doc.sections) == 3, f"Expected 3 Word sections, got {len(doc.sections)}"
    for idx, sec in enumerate(doc.sections):
        w, h = sec.page_width.inches, sec.page_height.inches
        assert abs(w - 8.27) < 0.05 and abs(h - 11.69) < 0.05, f"Sec {idx} non-A4: {w:.2f}x{h:.2f}"
        assert abs(sec.left_margin.inches - 1.5) < 0.01, f"Sec {idx} left margin={sec.left_margin.inches}"
        assert abs(sec.top_margin.inches - 1.0) < 0.01 and abs(sec.bottom_margin.inches - 1.0) < 0.01
        assert abs(sec.right_margin.inches - 1.0) < 0.01
    print("MARGINS_A4=PASS (3 sections, A4 8.27x11.69 in, L=1.5 in, T/B/R=1.0 in)")

    # Gate 3: Typography
    assert doc.styles["Normal"].font.name == "Times New Roman"
    assert doc.styles["Heading 1"].font.size.pt == 14
    assert doc.styles["Heading 2"].font.size.pt == 13
    assert doc.styles["Heading 3"].font.size.pt == 13
    assert doc.styles["Normal"].font.size.pt == 12
    assert doc.styles["Normal"].paragraph_format.line_spacing == 1.5
    assert doc.styles["Normal"].paragraph_format.alignment == WD_ALIGN_PARAGRAPH.JUSTIFY
    bad_fonts = []
    for p in doc.paragraphs:
        for r in p.runs:
            if r.font.name and r.font.name != "Times New Roman":
                bad_fonts.append(r.font.name)
    assert not bad_fonts, f"Non-TNR runs: {bad_fonts[:5]}"
    print("TYPOGRAPHY=PASS (Times New Roman throughout, H1=14pt, H2/H3=13pt, Body=12pt 1.5x Justified)")

    # Gate 4: Roman-to-Arabic page numbering in XML
    with zipfile.ZipFile(docx_path, "r") as zf:
        doc_xml = zf.read("word/document.xml").decode("utf-8", errors="replace")
        all_xml = "\n".join(
            zf.read(n).decode("utf-8", errors="replace")
            for n in zf.namelist()
            if n.endswith(".xml")
        )
    assert 'w:fmt="lowerRoman"' in doc_xml, "Missing lowerRoman pgNumType in section 2"
    # Word omits w:fmt="decimal" on save because decimal is the OOXML schema default; verify both pgNumType nodes exist
    pg_nums = re.findall(r"<w:pgNumType[^>]*>", doc_xml)
    assert len(pg_nums) == 2, f"Expected 2 pgNumType elements (Sec2 + Sec3), got {pg_nums}"
    assert 'w:start="1"' in pg_nums[1] and ('w:fmt="decimal"' in pg_nums[1] or "w:fmt=" not in pg_nums[1]), f"Sec 3 not decimal start 1: {pg_nums[1]}"
    assert 'TOC \\o "1-3"' in doc_xml or "TOC \\o" in doc_xml, "Missing real Word TOC field"
    print("PAGE_NUMBERS=PASS (Sec1 unnumbered, Sec2 lowerRoman i+, Sec3 decimal restart 1)")

    # Gate 5: All required structural parts
    full_text = "\n".join(p.text for p in doc.paragraphs)
    for t in doc.tables:
        for row in t.rows:
            for c in row.cells:
                full_text += "\n" + c.text
    required_markers = [
        "National Institute of Business Management",
        "The project is submitted in partial fulfillment of the requirement of the Higher National Diploma in Software Engineering (HNDSE26.1F)",
        "We hereby declare that this dissertation represents our own work, conducted under the supervision of [ENTER SUPERVISOR'S FULL NAME]",
        "Table of Contents",
        "List of Keywords, Abbreviated Terms, Tables and Figures",
        "Chapter 1: Introduction",
        "1.1 Introduction of the Domain",
        "1.2 Research Gap",
        "1.3 Research Problem Definition",
        "1.4 Research Objectives",
        "1.5 Proposed Solution",
        "1.6 Chapter Summary",
        "Chapter 2: Methodology",
        "Chapter 3: Analysis",
        "Chapter 4: Solution Design and Development",
        "Chapter 5: Cost of Solution Development, Target Market and Implementation Plan",
        "Chapter 6: Discussion and Conclusion",
        "Chapter 7: References",
        "Chapter 8: Appendices",
        "Appendix A:",
        "Appendix B:",
        "Appendix C:",
        "Appendix D:",
        "Appendix E:",
    ]
    missing = [m for m in required_markers if m not in full_text]
    assert not missing, f"Missing markers: {missing}"
    print("ALL_PARTS_PRESENT=PASS (Cover, Title, Declaration, TOC, Lists, Ch 1-8, Appendices A-E)")

    # Gate: 8 Figures embedded + Paginated Lists + Technical Fixes
    fig_caps = [f"Figure {x}:" for x in ("3.1", "3.2", "3.3", "3.4", "3.5", "3.6", "4.1", "5.1")]
    for fc in fig_caps:
        assert fc in full_text, f"Missing figure caption {fc}"
    with zipfile.ZipFile(docx_path, "r") as zf:
        media_files = [n for n in zf.namelist() if n.startswith("word/media/")]
    assert len(media_files) >= 8, f"Expected >=8 embedded images, found {len(media_files)}"
    print(f"FIGURES_8_OK=PASS ({len(media_files)} embedded media files; all 8 Figure 3.1-5.1 captions verified)")

    # Gate: Tag size fix
    assert "32-byte authenticated encryption tag" not in full_text
    assert "16-byte Poly1305 authentication tag (32 bytes total wire overhead)" in full_text
    print("TAG_SIZE_FIX=PASS (16-byte Poly1305 authentication tag, 32-byte total wire overhead)")

    # Gate: Option A live DB column parity
    assert "jsonb_pretty(metadata) AS metadata_jsonb" in full_text
    assert "metadata_jsonb" in full_text
    print("DB_COL_FIX=PASS (Option A: physical metadata JSONB + DBeaver alias metadata_jsonb)")

    # Gate: December 2026 Costing arithmetic
    for bad_cost in ("$449", "LKR 300", "$8,049", "LKR 360,000", "LKR 134,700", "LKR 1,920,000"):
        assert bad_cost not in full_text, f"Stale costing token found: {bad_cost}"
    for req_cost in ("$499.00", "LKR 333", "LKR 166,167", "LKR 2,131,200", "$8,099.00", "LKR 2,696,967.00"):
        assert req_cost in full_text, f"Missing 2026 costing token: {req_cost}"
    print("COSTING_FIX=PASS ($499/yr, LKR 333/USD, LKR 2,696,967.00 exact match)")

    # Gate: Acronym sync
    assert "Fast-Path Locking" not in full_text and "Compact Cascading" not in full_text
    assert "Fenced Lease-Idempotency Protocol" in full_text and "Cascading Bloom Filter" in full_text
    print("ACRONYM_SYNC=PASS (FLIP & CCBF definitions synchronised)")

    # Gate: Symbols & Appendix D phrasing
    for bad_sym in ("74.31 us", "40.42 us", "100 us", "4.02x", "15.3x", "12-paper research gap"):
        assert bad_sym not in full_text, f"Stale symbol/phrasing found: {bad_sym}"
    for good_sym in ("74.31 µs", "40.42 µs", "100 µs", "4.02×", "15.3×", "research gap and literature review"):
        assert good_sym in full_text, f"Missing expected symbol/phrasing: {good_sym}"
    print("SYMBOLS_FIX=PASS (Proper Unicode microsecond/multiplier symbols & Appendix D phrasing)")

    # Gate: Paginated List of Tables & List of Figures (verify non-empty numeric PAGEREF values updated by Word)
    lot_tbl = next(t for t in doc.tables if len(t.rows) > 10 and t.rows[0].cells[0].text.strip() == "Table Ref.")
    lof_tbl = next(t for t in doc.tables if len(t.rows) >= 8 and t.rows[0].cells[0].text.strip() == "Figure Ref.")
    assert len(lot_tbl.rows) == 15, f"Expected header + 14 tables, got {len(lot_tbl.rows)}"
    assert len(lof_tbl.rows) == 9, f"Expected header + 8 figures, got {len(lof_tbl.rows)}"
    for tbl_name, t_obj in (("LOT", lot_tbl), ("LOF", lof_tbl)):
        for r in t_obj.rows[1:]:
            pg_txt = r.cells[2].text.strip()
            assert pg_txt.isdigit(), f"{tbl_name} page cell not numeric: {pg_txt!r}"
    assert "Error! Bookmark" not in full_text and "Error! Bookmark" not in doc_xml
    print("ALL_LISTS_PAGINATED=PASS (TOC + 14-table LOT + 8-figure LOF dynamically paginated)")

    # Gate 7: Harvard Citations Cross-Check
    cit_keys = [
        "Rescorla, 2018", "NIST, 2024", "Connolly, Schwabe", "Fett et al., 2023",
        "Backman, Richer", "Nir & Langley, 2018", "Greshake et al., 2023",
        "OWASP Foundation, 2023a", "OWASP Foundation, 2023b", "Sommerville", "O'Connor et al., 2020",
        "Bernstein et al., 2012",
    ]
    for ck in cit_keys:
        assert ck in full_text, f"Missing citation {ck}"
    print("HARVARD_REFS=PASS (12 verified Harvard citations matched across body & Chapter 7)")

    # Gate 8: Zero Red-Flag Leak
    forbidden = [
        "#![forbid", "NO_README=PASS", "LEGACY_CONTAM", "ADR-309",
        "NimnaOfficial/HyperII-Core-Private", "FinalTestSite", "Chapter Summery", "`",
    ]
    leaks = [f for f in forbidden if f in full_text or (f != "`" and f in all_xml)]
    assert not leaks, f"Forbidden red-flag strings leaked: {leaks}"
    print("CLEAN_ACADEMIC=PASS (0 red-flag/code/typo/backtick leaks)")


    print("NIBM_FORMAT=PASS (A4, 1.5in L / 1.0in T/B/R, TNR 14/13/12, 1.5x Justify, Roman->Arabic)")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--figs-only", action="store_true", help="Generate only the 8 diagrams into _dissertation_figs_tmp/")
    parser.add_argument("--keep-figs", action="store_true", help="Keep _dissertation_figs_tmp/ after build for visual inspection")
    args = parser.parse_args()

    if args.figs_only:
        figs = generate_all_figures(TMP_FIGS_DIR)
        print("GENERATED_FIGS_ONLY:", [k for k, v in figs.items() if v is not None])
        return

    out = build_dissertation(keep_figs=args.keep_figs)
    print(f"Generated: {out}")
    run_ooxml_audit(out)


if __name__ == "__main__":
    main()
