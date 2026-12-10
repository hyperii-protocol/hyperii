#!/usr/bin/env python3
"""
Generates high-DPI (300 DPI) academic figures on pure white backgrounds
with black ink / clean grayscale accents for the HyperII v3.0 PPTX presentation.
"""

import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np

plt.rcParams["font.family"] = "sans-serif"
plt.rcParams["font.sans-serif"] = ["DejaVu Sans", "Arial", "Calibri"]
plt.rcParams["axes.edgecolor"] = "#000000"
plt.rcParams["axes.linewidth"] = 0.8


def fig1_tax_vs_hyperii():
    fig, ax = plt.subplots(figsize=(10, 4.4), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.4)
    ax.axis("off")

    # Top row: Legacy 5-Daemon Translation Tax
    ax.text(0.2, 4.05, "A. Legacy '5-Daemon Hybrid API Tax' (Multiple Serializations & Stripped Context)",
            fontsize=10.5, fontweight="bold", color="#000000")

    legacy_boxes = [
        (0.2, 3.0, 1.5, 0.75, "Client Request\n(JSON / Text)"),
        (2.1, 3.0, 1.5, 0.75, "REST / GraphQL\nGateway (Parse #1)"),
        (4.0, 3.0, 1.5, 0.75, "gRPC / Envoy\nProxy (Parse #2)"),
        (5.9, 3.0, 1.5, 0.75, "WS / Kafka\nBroker (Parse #3)"),
        (7.8, 3.0, 1.9, 0.75, "App Service\n(14-38 Heap Allocs)"),
    ]
    for x, y, w, h, lbl in legacy_boxes:
        rect = patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.04",
                                      facecolor="#F3F4F6", edgecolor="#000000", linewidth=1.0)
        ax.add_patch(rect)
        ax.text(x + w/2, y + h/2, lbl, ha="center", va="center", fontsize=8, color="#000000")

    for i in range(4):
        x1 = legacy_boxes[i][0] + legacy_boxes[i][2] + 0.05
        x2 = legacy_boxes[i+1][0] - 0.05
        ax.annotate("", xy=(x2, 3.375), xytext=(x1, 3.375),
                    arrowprops=dict(arrowstyle="->", color="#000000", lw=1.2))
        ax.text((x1+x2)/2, 3.55, "Copy", ha="center", fontsize=6.5, color="#374151")

    ax.text(5.0, 2.55,
            "Result: 240B-450B Wire Overhead | 1,420-2,890 ns Deserialization | 14.5-28.2 ms p99.9 Latency | High GC & CPU Power Tax",
            ha="center", fontsize=8, style="italic", color="#111827")

    # Divider line
    ax.plot([0.2, 9.8], [2.25, 2.25], color="#9CA3AF", linestyle="--", linewidth=0.9)

    # Bottom row: HyperII v3.0 Single-Pass Architecture
    ax.text(0.2, 1.85, "B. HyperII v3.0 Single-Pass Zero-Copy Unification (HNX v3 + HES-Aligned)",
            fontsize=10.5, fontweight="bold", color="#000000")

    hyper_boxes = [
        (0.2, 0.75, 1.9, 0.8, "Polyglot SDKs (7 Runtimes)\nhyperii_arc_buf_t Pinning"),
        (2.7, 0.75, 2.0, 0.8, "HCS & Tainted<T> Guard\n5 Verbs + BADP 1-RTT DAG"),
        (5.3, 0.75, 1.95, 0.8, "HES-Aligned Wire View\n1.55 ns/op (0 Heap Allocs)"),
        (7.85, 0.75, 1.9, 0.8, "HNX v3 + X-Wing / AF_XDP\n32B Overhead (2.45M req/s)"),
    ]
    for x, y, w, h, lbl in hyper_boxes:
        rect = patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.04",
                                      facecolor="#FFFFFF", edgecolor="#000000", linewidth=1.6)
        ax.add_patch(rect)
        ax.text(x + w/2, y + h/2, lbl, ha="center", va="center", fontsize=7.8, fontweight="bold", color="#000000")

    for i in range(3):
        x1 = hyper_boxes[i][0] + hyper_boxes[i][2] + 0.06
        x2 = hyper_boxes[i+1][0] - 0.06
        ax.annotate("", xy=(x2, 1.15), xytext=(x1, 1.15),
                    arrowprops=dict(arrowstyle="->", color="#000000", lw=1.6))
        ax.text((x1+x2)/2, 1.28, "0-Copy", ha="center", fontsize=6.5, fontweight="bold", color="#000000")

    ax.text(5.0, 0.3,
            "Result: 119x Faster Than gRPC (1.55 ns) | 7.2x Higher Single-Core Throughput | 0 Heap Allocations | PQ CNSA 2.0 Secure",
            ha="center", fontsize=8.2, fontweight="bold", color="#000000")

    plt.tight_layout(pad=0.3)
    plt.savefig("scratch/fig1_tax_vs_hyperii.png", dpi=300, facecolor="#FFFFFF")
    plt.close()


def fig2_benchmarks():
    fig, axes = plt.subplots(1, 3, figsize=(11.5, 4.0), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")

    protocols = ["GraphQL", "REST+JSON", "gRPC", "HyperII v3"]
    hatches = ["///", "...", "\\\\", ""]
    fills = ["#E5E7EB", "#D1D5DB", "#9CA3AF", "#111827"]

    # Panel 1: Field Deserialization Latency (ns) - Log scale
    lat = [2890, 1420, 185, 1.55]
    bars1 = axes[0].bar(protocols, lat, color=fills, edgecolor="#000000", linewidth=1.0, hatch=hatches)
    axes[0].set_yscale("log")
    axes[0].set_ylim(0.5, 8000)
    axes[0].set_title("Field Deserialization (ns)\n(Lower is Better — Log Scale)", fontsize=9.5, fontweight="bold", color="#000000")
    axes[0].grid(axis="y", linestyle=":", color="#9CA3AF", alpha=0.7)
    for b, val in zip(bars1, lat):
        axes[0].text(b.get_x() + b.get_width()/2, val * 1.25, f"{val} ns", ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#000000")

    # Panel 2: Single-Core Throughput (k req/s)
    tput = [28, 85, 340, 2450]
    bars2 = axes[1].bar(protocols, tput, color=fills, edgecolor="#000000", linewidth=1.0, hatch=hatches)
    axes[1].set_ylim(0, 2900)
    axes[1].set_title("1-Core Throughput (k req/s)\n(Higher is Better — AMD EPYC 9654)", fontsize=9.5, fontweight="bold", color="#000000")
    axes[1].grid(axis="y", linestyle=":", color="#9CA3AF", alpha=0.7)
    for b, val in zip(bars2, tput):
        lbl = f"{val/1000:.2f}M" if val >= 1000 else f"{val}k"
        axes[1].text(b.get_x() + b.get_width()/2, val + 60, lbl, ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#000000")

    # Panel 3: p99.9 Tail Latency (ms)
    p99 = [28.2, 14.5, 3.8, 0.24]
    bars3 = axes[2].bar(protocols, p99, color=fills, edgecolor="#000000", linewidth=1.0, hatch=hatches)
    axes[2].set_ylim(0, 33)
    axes[2].set_title("p99.9 Tail Latency (ms)\n(Lower is Better — 15.8x vs gRPC)", fontsize=9.5, fontweight="bold", color="#000000")
    axes[2].grid(axis="y", linestyle=":", color="#9CA3AF", alpha=0.7)
    for b, val in zip(bars3, p99):
        axes[2].text(b.get_x() + b.get_width()/2, val + 0.8, f"{val} ms", ha="center", va="bottom", fontsize=7.5, fontweight="bold", color="#000000")

    for ax in axes:
        ax.set_facecolor("#FFFFFF")
        ax.tick_params(axis="x", labelsize=8, colors="#000000")
        ax.tick_params(axis="y", labelsize=8, colors="#000000")
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    plt.tight_layout(pad=1.0)
    plt.savefig("scratch/fig2_benchmarks.png", dpi=300, facecolor="#FFFFFF")
    plt.close()


def fig5_lifecycle_seq():
    fig, ax = plt.subplots(figsize=(11.5, 3.8), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 3.8)
    ax.axis("off")

    steps = [
        (0.2, 2.1, 2.0, 1.1, "1. SDK & FFI Slab\nhyperii_arc_buf_t\n(0 Copies Across ABI)"),
        (2.6, 2.1, 2.0, 1.1, "2. HCS & AI Guard\n5 Verbs + BADP DAG\nTainted<T> HITL Gate"),
        (5.0, 2.1, 2.0, 1.1, "3. HES Wire Codec\nHES-Aligned 64-Bit\nArena Cursor (1.55 ns)"),
        (7.4, 2.1, 2.0, 1.1, "4. PQ Crypto\nX-Wing + ML-DSA-65\nTree-KES + 256B HGEI"),
        (9.8, 2.1, 2.0, 1.1, "5. HNX & AF_XDP\n16B Header + 4 CPCP\nUMEM 100 Mpps Ring"),
    ]
    for x, y, w, h, lbl in steps:
        rect = patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.04",
                                      facecolor="#F9FAFB", edgecolor="#000000", linewidth=1.3)
        ax.add_patch(rect)
        ax.text(x + w/2, y + h/2, lbl, ha="center", va="center", fontsize=8, fontweight="bold", color="#000000")

    for i in range(4):
        ax.annotate("", xy=(steps[i+1][0] - 0.05, 2.65), xytext=(steps[i][0] + steps[i][2] + 0.05, 2.65),
                    arrowprops=dict(arrowstyle="->", color="#000000", lw=1.4))

    # Row 2 (right to left or continuation)
    steps2 = [
        (9.8, 0.35, 2.0, 1.1, "6. HDS / HNR Mesh\nRFC 5780 + GP-GFR\n256B Sphinx Mixnet"),
        (7.4, 0.35, 2.0, 1.1, "7. Wasm & FROST-BFT\nFuel Sandbox + SMR\nZK-Rollup Pinning"),
        (5.0, 0.35, 2.0, 1.1, "8. Chaos Verification\nhyperii-sim PRNG\n<10 ms SLO Check"),
        (2.6, 0.35, 2.0, 1.1, "9. Quantum Substrates\nLEO ISL + Soliton\nSNMU (299) / HAMU (300)"),
        (0.2, 0.35, 2.0, 1.1, "10. Conformance Seal\n240B BLAKE3 MAC\nCONF-001..CONF-282"),
    ]
    for x, y, w, h, lbl in steps2:
        rect = patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.04",
                                      facecolor="#FFFFFF", edgecolor="#000000", linewidth=1.3)
        ax.add_patch(rect)
        ax.text(x + w/2, y + h/2, lbl, ha="center", va="center", fontsize=8, fontweight="bold", color="#000000")

    # Down arrow from 5 -> 6
    ax.annotate("", xy=(10.8, 1.50), xytext=(10.8, 2.05),
                arrowprops=dict(arrowstyle="->", color="#000000", lw=1.4))
    # Left arrows 6 -> 7 -> 8 -> 9 -> 10
    for i in range(4):
        ax.annotate("", xy=(steps2[i+1][0] + steps2[i+1][2] + 0.05, 0.9), xytext=(steps2[i][0] - 0.05, 0.9),
                    arrowprops=dict(arrowstyle="->", color="#000000", lw=1.4))

    plt.tight_layout(pad=0.2)
    plt.savefig("scratch/fig5_lifecycle_seq.png", dpi=300, facecolor="#FFFFFF")
    plt.close()


def fig6_scope_progress():
    fig, ax = plt.subplots(figsize=(10.5, 3.6), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")

    eras = [
        "Era 1: Core\n(Ph 1-10)",
        "Era 2: Enclaves\n(Ph 11-20)",
        "Era 3: LEO/Edge\n(Ph 21-30)",
        "Era 4: ZK/Mesh\n(Ph 31-50)",
        "Era 5: Cryo/Optic\n(Ph 51-100)",
        "Era 6: Space-Gnd\n(Ph 101-140)",
        "Era 7: Milestone\n(Ph 141)"
    ]
    cum_stages = [38, 58, 80, 118, 218, 298, 300]
    cum_gates = [20, 40, 62, 100, 200, 280, 282]

    x = np.arange(len(eras))
    w = 0.35
    b1 = ax.bar(x - w/2, cum_stages, width=w, label="Cumulative Architecture Stages (Target: 300)", color="#111827", edgecolor="#000000")
    b2 = ax.bar(x + w/2, cum_gates, width=w, label="Cumulative Conformance Gates (Target: 282)", color="#D1D5DB", edgecolor="#000000", hatch="//")

    for rect in b1:
        h = rect.get_height()
        ax.text(rect.get_x() + rect.get_width()/2, h + 6, str(h), ha="center", va="bottom", fontsize=8, fontweight="bold", color="#000000")
    for rect in b2:
        h = rect.get_height()
        ax.text(rect.get_x() + rect.get_width()/2, h + 6, str(h), ha="center", va="bottom", fontsize=8, fontweight="bold", color="#374151")

    ax.axhline(256, color="#6B7280", linestyle="--", linewidth=0.9)
    ax.text(0.05, 261, "8-Bit Binary Boundary (CONF-256) -> 9-Bit Conformance Era", fontsize=7.5, style="italic", color="#374151")

    ax.set_xticks(x)
    ax.set_xticklabels(eras, fontsize=8, color="#000000")
    ax.set_ylim(0, 345)
    ax.set_ylabel("Cumulative Verified Units", fontsize=9, fontweight="bold", color="#000000")
    ax.set_title("HyperII v3.0 Quantitative Scope Expansion Across All 7 Engineering Eras (100% Complete)", fontsize=10, fontweight="bold", color="#000000")
    ax.legend(loc="upper left", frameon=True, facecolor="#FFFFFF", edgecolor="#000000", fontsize=8)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="y", linestyle=":", color="#D1D5DB")

    plt.tight_layout(pad=0.6)
    plt.savefig("scratch/fig6_scope_progress.png", dpi=300, facecolor="#FFFFFF")
    plt.close()


def fig7_horizon_roadmap():
    fig, ax = plt.subplots(figsize=(10.5, 3.6), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.2)
    ax.axis("off")

    milestones = [
        (0.2, 2.7, 2.1, 1.05, "COMPLETED (100%)\nPhases 1-141\nStages 1-300 (CONF-282)\n1,941 Tests Passing", "#F3F4F6", "#000000", True),
        (2.7, 2.7, 2.1, 1.05, "NEXT: Phases 142-155\nFPGA SmartNIC Silicon\nVerilog / VHDL Synthesis\n(<80 ns Hardware Ingress)", "#F3F4F6", "#000000", False),
        (5.2, 2.7, 2.1, 1.05, "NEXT: Phases 156-170\nLEO Satellite Trials\nCubeSat HAMU / HAME\nOptical ISL Flight Tests", "#F3F4F6", "#000000", False),
        (7.7, 2.7, 2.1, 1.05, "FINAL HORIZON\nIETF RFC Track + Audits\nGlobal Registry SDKs\nPlanetary Sovereign Mesh", "#FFFFFF", "#000000", False),
    ]
    for x, y, w, h, lbl, bg, fg, is_done in milestones:
        lw = 2.0 if is_done else 1.2
        ls = "-" if is_done else "--"
        rect = patches.FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.05",
                                      facecolor=bg, edgecolor="#000000", linewidth=lw, linestyle=ls)
        ax.add_patch(rect)
        ax.text(x + w/2, y + h/2, lbl, ha="center", va="center", fontsize=8, fontweight="bold", color=fg)

    for i in range(3):
        x1 = milestones[i][0] + milestones[i][2] + 0.06
        x2 = milestones[i+1][0] - 0.06
        ax.annotate("", xy=(x2, 3.225), xytext=(x1, 3.225),
                    arrowprops=dict(arrowstyle="->", color="#000000", lw=1.4))

    # Bottom status summary bar
    ax.add_patch(patches.Rectangle((0.2, 1.35), 9.6, 0.55, facecolor="#FFFFFF", edgecolor="#000000", linewidth=1.2))
    ax.add_patch(patches.Rectangle((0.2, 1.35), 9.6, 0.55, facecolor="#E5E7EB", edgecolor="#000000", linewidth=1.2))
    ax.text(5.0, 1.625, "CORE SOFTWARE ARCHITECTURE COMPLETION: 100.0% COMPLETE (300 / 300 STAGES  |  0 REMAINING PROTOCOL STAGES)",
            ha="center", va="center", fontsize=8.5, fontweight="bold", color="#000000")

    ax.text(5.0, 0.65,
            "Remaining Implementation Scope is Strictly Operational & Hardware-Bound:\n"
            "Silicon Offload (SmartNIC Verilog) • Space-Ground Avionics Integration • External Third-Party Security Audits • IETF RFC Ratification",
            ha="center", va="center", fontsize=8, color="#111827")

    plt.tight_layout(pad=0.3)
    plt.savefig("scratch/fig7_horizon_roadmap.png", dpi=300, facecolor="#FFFFFF")
    plt.close()


def fig8_hnx_header_cpcp():
    fig, ax = plt.subplots(figsize=(11.5, 3.6), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 3.8)
    ax.axis("off")

    # Left: 16-Byte HNX v3 Short Header + 16-Byte AEAD Tag (Bit-level Wire Format)
    ax.text(0.2, 3.50, "A. HNX v3 16B Short Header (+16B Tag = 32B Overhead)", fontsize=8.8, fontweight="bold", color="#000000")
    ax.text(0.2, 3.22, "  0              8             16             24             31 bits", family="monospace", fontsize=7.5, color="#374151")

    rows_hdr = [
        (0.2, 2.55, [(1.35, "Flags (1B)\n[0|1|K|S|PN|Cls]"), (1.35, "Path_ID (1B)\n(0..255 Paths)"), (2.7, "Key_Epoch_Lo (2B)\n(Tree-KES Epoch Low)")], "#F3F4F6"),
        (0.2, 1.90, [(5.4, "Destination_Conn_ID (64 bits / 8 Bytes)\nStateless CID Routing & Hardware XSKMAP Steering")], "#FFFFFF"),
        (0.2, 1.25, [(5.4, "Truncated_PN (32 bits / 4 Bytes)\nReconstructed to 62-bit Anti-Replay Packet Number")], "#F3F4F6"),
        (0.2, 0.55, [(5.4, "Payload (HES-Aligned / Compact / Columnar) + 16B ChaCha20-Poly1305 Tag\nHeader Bound as AAD (Tamper-Proof Flags & Path_ID)")], "#E5E7EB"),
    ]
    for rx, ry, cols, bg in rows_hdr:
        cx = rx
        for cw, clbl in cols:
            rect = patches.Rectangle((cx, ry), cw, 0.60, facecolor=bg, edgecolor="#000000", linewidth=1.1)
            ax.add_patch(rect)
            ax.text(cx + cw/2, ry + 0.30, clbl, ha="center", va="center", fontsize=7.3, fontweight="bold", color="#000000")
            cx += cw

    ax.text(2.9, 0.25, "Total Framing Overhead: 32 Bytes (vs. QUIC ~48-60B, HTTP/2 48B)", ha="center", fontsize=7.5, style="italic", color="#111827")

    # Divider
    ax.plot([5.95, 5.95], [0.2, 3.6], color="#9CA3AF", linestyle="--", linewidth=0.9)

    # Right: 4-Pool Class-Partitioned Credit Pools (CPCP) + 1 KiB DRR
    ax.text(6.2, 3.50, "B. 4-Pool CPCP Isolation & 1 KiB DRR Relay Preemption (< 1 us)", fontsize=8.8, fontweight="bold", color="#000000")

    pools = [
        (8.4, 2.65, 3.3, 0.58, "P0Control: ACKs, Receipts, Desync\nNon-Borrowable Floor: 256 KiB", "#F3F4F6"),
        (8.4, 1.95, 3.3, 0.58, "P1RealtimeRpc: Financial / RPC Calls\nNon-Borrowable Floor: 1 MiB", "#FFFFFF"),
        (8.4, 1.25, 3.3, 0.58, "P2Interactive: Streams & Studio Feeds\nBorrowable Shared Flow Window", "#F3F4F6"),
        (8.4, 0.55, 3.3, 0.58, "P3Bulk: Cold Archives & Replication\n1 KiB Quantum Preemption Throttling", "#E5E7EB"),
    ]
    # Demux box
    demux = patches.FancyBboxPatch((6.2, 1.55), 1.5, 0.95, boxstyle="round,pad=0.04", facecolor="#FFFFFF", edgecolor="#000000", linewidth=1.5)
    ax.add_patch(demux)
    ax.text(6.95, 2.025, "DRR Relay\nScheduler\n(1 KiB Slice)", ha="center", va="center", fontsize=7.8, fontweight="bold", color="#000000")

    for px, py, pw, ph, plbl, pbg in pools:
        rect = patches.FancyBboxPatch((px, py), pw, ph, boxstyle="round,pad=0.03", facecolor=pbg, edgecolor="#000000", linewidth=1.1)
        ax.add_patch(rect)
        ax.text(px + pw/2, py + ph/2, plbl, ha="center", va="center", fontsize=7.2, fontweight="bold", color="#000000")
        ax.annotate("", xy=(px - 0.04, py + ph/2), xytext=(7.75, 2.025),
                    arrowprops=dict(arrowstyle="->", color="#000000", lw=1.0))

    ax.text(9.05, 0.25, "Invariant (TLA+ Proven): Liveness_P0P1NeverStarvedByP3", ha="center", fontsize=7.5, fontweight="bold", color="#000000")

    plt.tight_layout(pad=0.25)
    plt.savefig("scratch/fig8_hnx_header_cpcp.png", dpi=300, facecolor="#FFFFFF")
    plt.close()


if __name__ == "__main__":
    fig1_tax_vs_hyperii()
    fig2_benchmarks()
    fig5_lifecycle_seq()
    fig6_scope_progress()
    fig7_horizon_roadmap()
    fig8_hnx_header_cpcp()
    print("[SUCCESS] Generated all 6 high-DPI academic illustrations!")
