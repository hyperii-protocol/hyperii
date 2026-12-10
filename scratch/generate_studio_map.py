#!/usr/bin/env python3
"""
Generates a high-DPI labeled wireframe schematic map of the
HyperII v3.0 Studio UI (http://127.0.0.1:8080/v3/studio) for the visual demo PDF.
"""

import matplotlib.pyplot as plt
import matplotlib.patches as patches

def make_studio_map():
    fig, ax = plt.subplots(figsize=(11.5, 6.8), dpi=300)
    fig.patch.set_facecolor("#FFFFFF")
    ax.set_facecolor("#FFFFFF")
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 7.2)
    ax.axis("off")

    def box(x, y, w, h, title, desc, bg="#F8FAFC", border="#0F172A", lw=1.2, title_fs=8.2, desc_fs=6.8):
        r = patches.Rectangle((x, y), w, h, facecolor=bg, edgecolor=border, linewidth=lw)
        ax.add_patch(r)
        ax.text(x + w/2, y + h - 0.16, title, ha="center", va="top", fontsize=title_fs, fontweight="bold", color="#000000")
        if desc:
            ax.text(x + w/2, y + (h - 0.28)/2, desc, ha="center", va="center", fontsize=desc_fs, color="#1E293B")

    # Outer Browser Window Frame
    ax.add_patch(patches.Rectangle((0.1, 0.1), 11.8, 7.0, facecolor="#FFFFFF", edgecolor="#000000", linewidth=1.8))
    ax.text(6.0, 6.92, "BROWSER VIEW: http://127.0.0.1:8080/v3/studio  (HyperII v3.0.0-FINAL Interactive Studio)",
            ha="center", va="center", fontsize=8.8, fontweight="bold", color="#000000")

    # TOP HUD BAR
    box(0.25, 6.00, 11.5, 0.72,
        "1. TOP HUD HEADER BAR (Live Counters & Status Rings)",
        "Left: Brand (HYPERII // V3.0) | Center: <HGEI_V3, HNX_16B> + 11 Live Telemetry Counters (STREAM, PKTS, 0-COPY, TAINT_BLK, FLIP_EPOCH, REQ_LIVE)\nRight: Two Status Gauges -> [L0] PQ-TRUST // X-WING (ML-KEM-768 + Ed25519)   &   [L4] ADR-014 FIREWALL (Tainted<T> Armed)",
        bg="#E5E7EB", border="#000000", lw=1.4)

    # LEFT COLUMN (x: 0.25 .. 3.45, w=3.20)
    box(0.25, 4.78, 3.20, 1.08,
        "2A. WIRE SCHEMATIC & 4 KPI CARDS",
        "SVG HNX 16B Hexagon + Live Numbers:\nHES Zero-Copy (1.55ns) | Header (16 B)\nvs gRPC (53.2x) | vs GraphQL (264.5x)",
        bg="#F3F4F6")
    box(0.25, 3.12, 3.20, 1.54,
        "2B. PANEL [A]: CPCP 4-POOL & WAVEFORM",
        "• Pool Credits: P0 CTRL (64K), P1 RPC (1M),\n  P2 STRM (8M), P3 BULK (16M)\n• Real-time Throughput Sparkline\n• Animated Oscilloscope Canvas:\n  Green=4.20 GHz Nominal | Red=9.80 GHz Attack",
        bg="#FFFFFF")
    box(0.25, 0.65, 3.20, 2.35,
        "2C. PANEL [B]: 8-PARADIGM MATRIX TABLE",
        "Interactive Table with clickable EXEC buttons:\n01 REST (HCache) | 02 GraphQL (Bitmask)\n03 gRPC (16B+FLIP) | 04 SOAP (HES-Det)\n05 WebSocket (CPCP) | 06 Webhook (DRR)\n07 MCP AI (Tainted<T>) | 08 LF A2A (HCAP)\n+ Multi-Spline Convergence Graph",
        bg="#F3F4F6")

    # CENTER STAGE (x: 3.60 .. 8.40, w=4.80)
    box(3.60, 4.08, 4.80, 1.78,
        "3A. INTERACTIVE 3D MESH GLOBE & 4 TOPOLOGY MODES",
        "• Drag with mouse to rotate 3D wireframe globe\n• Shoots glowing Amber Arcs (HTTP 200) or Crimson Arcs (HTTP 403)\n• 4 Mode Switcher Buttons (Stage 35):\n  [GLOBE]  |  [AF_XDP RINGS]  |  [OHR RELAY]  |  [LANDMARK]",
        bg="#FFFFFF", border="#000000", lw=1.4)
    box(3.60, 2.48, 4.80, 1.48,
        "3B. 13-BUTTON GATEWAY TRANSMITTER DECK [CMD]",
        "Top Right Button: [★ AUTO-VERIFY ALL 13 ENDPOINTS]\n13 Clickable Test Buttons ([01 REST GET] .. [13 WS STREAM]) with live LEDs\nHighlight -> [09 MCP ATTACK!] (Red Danger Button -> triggers HTTP 403)",
        bg="#E5E7EB", border="#000000", lw=1.4)
    box(3.60, 0.65, 4.80, 1.71,
        "3C. WIRE INSPECTOR (JSON / 16B HEX) & CUSTOM COMPOSER",
        "• 5 Meta Cards: HTTP STATUS | PATH | ETAG | BRIDGED PROTO | TIMING/BYTES\n• Split Panes: Left = Decoded JSON Payload | Right = 16B HNX Header Hex Dump\n• Bottom Custom Composer Bar: [POST/GET] [/v3/mcp] [JSON Payload] [TRANSMIT]",
        bg="#FFFFFF")

    # RIGHT COLUMN (x: 8.55 .. 11.75, w=3.20)
    box(8.55, 4.30, 3.20, 1.56,
        "4A. PANEL [C]: HGEI ENCLAVE & FIREWALL",
        "• HGEI_V3_256 Hex & X-Wing KEM Specs\n• Enclave ID Badge (XIAOMING-V3, Epoch #7)\n• 4-Stage Ruler (L0->L2->L4->L6)\n• Alert Box: NOMINAL vs THREAT BLOCKED (403)",
        bg="#F3F4F6", title_fs=7.4)
    box(8.55, 2.48, 3.20, 1.70,
        "4B. PANEL [D]: LIVE LATENCY & DISPATCH",
        "• Scrolling SVG Latency Chart (0ms..5ms + AVG)\n• Dual Dispatch Cards:\n  [09 VERIFIED] Last 200 OK Endpoint\n  [10 INTERCEPT] Last 403 Blocked Threat",
        bg="#FFFFFF", title_fs=7.4)
    box(8.55, 0.65, 3.20, 1.71,
        "4C. PANEL [E]: CONFORMANCE & AUDIT LOG",
        "• 2x7 Glowing LED Dot-Matrix (CONF-001..013\n  across L0-L3 & L4-L7; C2 crimson for ADR-014)\n• Scrolling Real-Time Timestamped Audit Log",
        bg="#F3F4F6", title_fs=7.4)

    # BOTTOM TICKER FOOTER
    box(0.25, 0.22, 11.5, 0.34,
        "5. BOTTOM TICKER: HGEI_V3 (256B BLAKE3) | HNX_WIRE (16B) | HES_VIEW (1.55ns) | ADR_014 (TAINT ACTIVE) | CPCP (4-POOL) | #![forbid(unsafe_code)]",
        "", bg="#E5E7EB", title_fs=7.0)

    plt.tight_layout(pad=0.15)
    plt.savefig("scratch/fig_studio_ui_map.png", dpi=300, facecolor="#FFFFFF")
    plt.close()
    print("[SUCCESS] Generated scratch/fig_studio_ui_map.png")

if __name__ == "__main__":
    make_studio_map()
