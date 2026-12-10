#!/usr/bin/env python3
"""
Builds a complete, native, pixel-perfect draw.io (.drawio) XML diagram
for HyperII v3.0 (v3.0.0-FINAL) Unified Identity-First Communication Architecture.

Guarantees:
- Valid draw.io mxfile/mxGraphModel XML format
- Native collapsible Tier swimlane containers
- Mathematically spaced grid with ZERO node overlaps
- Minimal wire crossings (FUI_Studio aligned left over Bridge_Gateway)
- 52px inter-tier routing channels for clean orthogonal connectors
- Full accuracy against workspace crates, SDKs, specs, and deployment directories
"""

import html
import xml.etree.ElementTree as ET
from xml.dom import minidom

OUT_PATH = "docs/hyperii_v3_architecture.drawio"


class DrawioBuilder:
    def __init__(self, width=1840, height=2450):
        self.width = width
        self.height = height
        self.cells = []
        self._id_counter = 10
        self.nodes = {}       # id -> absolute bbox (x, y, w, h)
        self.containers = {}  # id -> (x, y, w, h)

    def next_id(self, prefix="cell"):
        self._id_counter += 1
        return f"{prefix}_{self._id_counter}"

    def add_banner(self, x, y, w, h, title, subtitle):
        cid = self.next_id("banner")
        label = (
            f"<div style='font-size:18px;font-weight:700;color:#FFFFFF;margin-bottom:4px;'>"
            f"{html.escape(title)}</div>"
            f"<div style='font-size:11px;font-weight:500;color:#CBD5E1;'>"
            f"{html.escape(subtitle)}</div>"
        )
        style = (
            "rounded=1;whiteSpace=wrap;html=1;fillColor=#0F172A;strokeColor=#334155;"
            "strokeWidth=2;shadow=1;arcSize=8;verticalAlign=middle;align=center;"
        )
        self.cells.append({
            "id": cid, "value": label, "style": style,
            "vertex": "1", "parent": "1",
            "x": x, "y": y, "w": w, "h": h,
        })
        self.nodes[cid] = (x, y, w, h)
        return cid

    def add_tier_container(self, cid, title, x, y, w, h, header_fill, body_fill, stroke):
        style = (
            f"swimlane;whiteSpace=wrap;html=1;startSize=34;rounded=1;arcSize=4;"
            f"fillColor={header_fill};fontColor=#FFFFFF;strokeColor={stroke};strokeWidth=2;"
            f"swimlaneFillColor={body_fill};fontSize=12;fontStyle=1;shadow=1;collapsible=1;"
        )
        self.cells.append({
            "id": cid, "value": html.escape(title), "style": style,
            "vertex": "1", "parent": "1",
            "x": x, "y": y, "w": w, "h": h,
        })
        self.containers[cid] = (x, y, w, h)
        return cid

    def add_node(self, cid, parent_id, rx, ry, w, h, title, subtitle="", badge="",
                 fill="#FFFFFF", stroke="#64748B", title_color="#0F172A", badge_color="#0369A1"):
        parts = [f"<div style='font-size:11px;font-weight:700;color:{title_color};line-height:1.25;'>{html.escape(title)}</div>"]
        if subtitle:
            parts.append(f"<div style='font-size:9.5px;font-weight:400;color:#475569;margin-top:3px;line-height:1.2;'>{html.escape(subtitle)}</div>")
        if badge:
            parts.append(f"<div style='font-size:8.5px;font-weight:600;color:{badge_color};margin-top:3px;line-height:1.2;'>{html.escape(badge)}</div>")
        label = "".join(parts)

        style = (
            f"rounded=1;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};"
            f"strokeWidth=1.5;shadow=1;arcSize=10;verticalAlign=middle;align=center;"
            f"spacingLeft=4;spacingRight=4;spacingTop=3;spacingBottom=3;"
        )
        self.cells.append({
            "id": cid, "value": label, "style": style,
            "vertex": "1", "parent": parent_id,
            "x": rx, "y": ry, "w": w, "h": h,
        })
        px, py, _, _ = self.containers[parent_id]
        self.nodes[cid] = (px + rx, py + ry, w, h)
        return cid

    def add_edge(self, src, dst, label="", color="#475569", dashed=False, bidir=False,
                 exit_pos=None, entry_pos=None, stroke_w=1.5, waypoints=None):
        assert src in self.nodes, f"Missing source node: {src}"
        assert dst in self.nodes, f"Missing target node: {dst}"
        eid = self.next_id("edge")
        style_parts = [
            "edgeStyle=orthogonalEdgeStyle",
            "rounded=1",
            "orthogonalLoop=1",
            "jettySize=auto",
            "html=1",
            f"strokeColor={color}",
            f"strokeWidth={stroke_w}",
            "fontSize=8.5",
            "fontColor=#1E293B",
            "labelBackgroundColor=#FFFFFF",
            "labelBorderColor=#E2E8F0",
        ]
        if dashed:
            style_parts.append("dashed=1")
            style_parts.append("dashPattern=4 4")
        if bidir:
            style_parts.append("startArrow=classic")
            style_parts.append("startFill=1")
        style_parts.append("endArrow=classic")
        style_parts.append("endFill=1")

        if exit_pos:
            ex, ey = exit_pos
            style_parts.append(f"exitX={ex};exitY={ey};exitDx=0;exitDy=0")
        if entry_pos:
            nx, ny = entry_pos
            style_parts.append(f"entryX={nx};entryY={ny};entryDx=0;entryDy=0")

        self.cells.append({
            "id": eid,
            "value": html.escape(label),
            "style": ";".join(style_parts) + ";",
            "edge": "1",
            "parent": "1",
            "source": src,
            "target": dst,
            "waypoints": waypoints or [],
        })
        return eid

    def check_overlaps(self):
        items = list(self.nodes.items())
        overlaps = []
        for i in range(len(items)):
            id1, (x1, y1, w1, h1) = items[i]
            for j in range(i + 1, len(items)):
                id2, (x2, y2, w2, h2) = items[j]
                if x1 < x2 + w2 and x1 + w1 > x2 and y1 < y2 + h2 and y1 + h1 > y2:
                    overlaps.append((id1, id2))
        return overlaps

    def to_xml(self):
        mxfile = ET.Element("mxfile", host="app.diagrams.net", agent="HyperII-Architecture-Builder", version="24.7.17")
        diagram = ET.SubElement(mxfile, "diagram", id="hyperii-v3-arch", name="HyperII v3.0 Full Architecture")
        model = ET.SubElement(
            diagram, "mxGraphModel",
            dx="1422", dy="900", grid="1", gridSize="10", guides="1", tooltips="1",
            connect="1", arrows="1", fold="1", page="1", pageScale="1",
            pageWidth=str(self.width), pageHeight=str(self.height),
            math="0", shadow="1", background="#F8FAFC"
        )
        root = ET.SubElement(model, "root")
        ET.SubElement(root, "mxCell", id="0")
        ET.SubElement(root, "mxCell", id="1", parent="0")

        for c in self.cells:
            if c.get("vertex") == "1":
                cell = ET.SubElement(
                    root, "mxCell", id=c["id"], value=c["value"],
                    style=c["style"], vertex="1", parent=c["parent"]
                )
                ET.SubElement(
                    cell, "mxGeometry",
                    x=str(c["x"]), y=str(c["y"]),
                    width=str(c["w"]), height=str(c["h"]),
                    **{"as": "geometry"}
                )
            else:
                cell = ET.SubElement(
                    root, "mxCell", id=c["id"], value=c["value"],
                    style=c["style"], edge="1", parent=c["parent"],
                    source=c["source"], target=c["target"]
                )
                geo = ET.SubElement(cell, "mxGeometry", relative="1", **{"as": "geometry"})
                if c.get("waypoints"):
                    arr = ET.SubElement(geo, "Array", **{"as": "points"})
                    for wx, wy in c["waypoints"]:
                        ET.SubElement(arr, "mxPoint", x=str(int(wx)), y=str(int(wy)))

        rough = ET.tostring(mxfile, encoding="utf-8")
        reparsed = minidom.parseString(rough)
        return reparsed.toprettyxml(indent="  ", encoding="utf-8").decode("utf-8")


def build_architecture():
    b = DrawioBuilder(width=1840, height=2440)
    W = 1760
    X = 40
    GAP = 52

    # Title Banner
    b.add_banner(
        X, 20, W, 68,
        "HYPERII v3.0 (v3.0.0-FINAL) — UNIFIED IDENTITY-FIRST COMMUNICATION ARCHITECTURE",
        "300 Stages (141 Phases)  |  282 / 282 Mandatory Gates (CONF-001..CONF-282)  |  1,941 Automated Tests Passing  |  Strict #![forbid(unsafe_code)]"
    )

    # =========================================================================
    # TIER 1: CLIENT APPLICATIONS, FUI STUDIO & POLYGLOT SDK LAYER
    # =========================================================================
    y = 108
    h1 = 205
    b.add_tier_container(
        "T1", "TIER 1: CLIENT APPLICATIONS, TACTICAL FUI STUDIO & POLYGLOT SDKs (sdks/)",
        X, y, W, h1, "#1E40AF", "#EFF6FF", "#1D4ED8"
    )
    b.add_node("Client_App", "T1", 630, 46, 500, 52,
               "Client Applications & Autonomous AI Agent Swarms",
               "Native Polyglot Consumers & Automated Multi-Agent Orchestrators",
               "Direct Zero-Copy SDK Invocation & Live Studio Telemetry",
               fill="#DBEAFE", stroke="#1D4ED8")

    # FUI_Studio on far right directly above Bridge_Gateway; 7 SDKs on left/center above Slab_Pool
    sdks = [
        ("CPP_SDK", "C99 / C++20 SDK", "sdks/c-cpp", "std::span RAII Slab"),
        ("TS_SDK", "TypeScript / Node.js", "sdks/typescript", "DataView Zero-Copy"),
        ("PY_SDK", "Python 3.13 SDK", "sdks/python", "memoryview ctypes"),
        ("CS_SDK", ".NET 9 C# SDK", "sdks/dotnet", "Native SafeHandle"),
        ("GO_SDK", "Go 1.22+ SDK", "sdks/go", "cgo Zero-Copy Slab"),
        ("JAVA_SDK", "Java 22+ / Kotlin", "sdks/java-kotlin", "Panama FFM API"),
        ("SWIFT_SDK", "Swift Mobile SDK", "sdks/swift-mobile", "iOS / macOS Pointer"),
        ("FUI_Studio", "Tactical FUI Studio", "crates/hyperii-bridge", "/v3/studio (60 FPS WS)"),
    ]
    for idx, (nid, title, sub, badge) in enumerate(sdks):
        rx = 24 + idx * 216
        fill = "#FEF3C7" if nid == "FUI_Studio" else "#FFFFFF"
        stroke = "#D97706" if nid == "FUI_Studio" else "#2563EB"
        b.add_node(nid, "T1", rx, 122, 198, 66, title, sub, badge, fill=fill, stroke=stroke)
        b.add_edge("Client_App", nid, color="#1D4ED8", exit_pos=(0.5, 1.0), entry_pos=(0.5, 0.0))

    # =========================================================================
    # TIER 2: UNIVERSAL C-ABI SLAB POOL & 5-IN-1 TRANSCODING GATEWAY
    # =========================================================================
    y += h1 + GAP
    h2 = 225
    b.add_tier_container(
        "T2", "TIER 2: UNIVERSAL C-ABI SLAB MEMORY BOUNDARY & 5-IN-1 TRANSCODING GATEWAY (hyperii-ffi & hyperii-bridge)",
        X, y, W, h2, "#6D28D9", "#F5F3FF", "#7C3AED"
    )
    # Far Left: Poison_Latch (directly above Tier 3 EBNF_Parser) -> Center-Left: Slab_Pool -> Center-Right: 6 Legacy Protocols (2 rows w/ 34px center routing aisle) -> Far Right: Bridge_Gateway (directly below FUI_Studio)
    b.add_node("Poison_Latch", "T2", 24, 64, 310, 96,
               "Transaction Poison Latch",
               "crates/hyperii-ffi (Miri-Checked Boundary)",
               "std::panic::catch_unwind Panic Containment",
               fill="#FFFFFF", stroke="#6D28D9")
    b.add_node("Slab_Pool", "T2", 390, 64, 340, 96,
               "Lock-Free Atomic Slab Buffer Pool",
               "crates/hyperii-ffi (hyperii_arc_buf_t)",
               "ADR-312 Decoupled Slab • Zero-Copy Pinning",
               fill="#FFFFFF", stroke="#6D28D9")

    legacy_protocols = [
        ("Legacy_REST", "REST GET / POST", "HTTP/1.1 JSON", "HCache & HCS Act"),
        ("Legacy_GRPC", "gRPC / HTTP2", "Protobuf Streams", "16B HNX + FLIP"),
        ("Legacy_GraphQL", "GraphQL Engine", "Field Bitmask", "O(1) Bitmask"),
        ("Legacy_SOAP", "SOAP / XML", "Enterprise Receipt", "HES-Det Receipt"),
        ("Legacy_WS", "WebSocket & Webhook", "RFC 6455 / QUIC", "60 FPS / 1KiB DRR"),
        ("Legacy_MCP", "MCP & LF A2A", "AI Agent Tools", "Agent Task (202)"),
    ]
    for idx, (nid, title, sub, badge) in enumerate(legacy_protocols):
        col = idx % 3
        row = idx // 3
        rx = 795 + col * 210
        ry = 44 + row * 94  # 36px clean horizontal aisle between Row 0 (bottom=102) and Row 1 (top=138)
        b.add_node(nid, "T2", rx, ry, 194, 58, title, sub, badge, stroke="#7C3AED")

    b.add_node("Bridge_Gateway", "T2", 1466, 64, 270, 96,
               "5-in-1 Transcoding Gateway",
               "crates/hyperii-bridge (13 Live Endpoints)",
               "REST • gRPC • GraphQL • SOAP • WS • MCP",
               fill="#EDE9FE", stroke="#6D28D9")

    # Row 0 exits bottom into middle aisle (y=120); Row 1 exits top into middle aisle (y=120) -> enters Bridge_Gateway left side
    for idx, (nid, _, _, _) in enumerate(legacy_protocols):
        row = idx // 3
        ey = 1.0 if row == 0 else 0.0
        b.add_edge(nid, "Bridge_Gateway", color="#7C3AED", exit_pos=(0.5, ey), entry_pos=(0.0, 0.5))

    # Bridge_Gateway routes cleanly under Legacy rows (y_t2 + 210) to Slab_Pool
    y_t2_bus = y + 212
    b.add_edge("Bridge_Gateway", "Slab_Pool", "Normalizes into slab", color="#6D28D9",
               exit_pos=(0.5, 1.0), entry_pos=(0.75, 1.0),
               waypoints=[(X + 1601, y_t2_bus), (X + 645, y_t2_bus)])
    b.add_edge("Slab_Pool", "Poison_Latch", "Verifies safety", color="#6D28D9", exit_pos=(0.0, 0.5), entry_pos=(1.0, 0.5))

    for nid, _, _, _ in sdks:
        if nid == "FUI_Studio":
            b.add_edge("FUI_Studio", "Bridge_Gateway", "60 FPS Telemetry", color="#D97706", bidir=True, exit_pos=(0.5, 1.0), entry_pos=(0.5, 0.0))
        else:
            b.add_edge(nid, "Slab_Pool", color="#2563EB", exit_pos=(0.5, 1.0), entry_pos=(0.5, 0.0))

    # =========================================================================
    # TIER 3: CONTRACT COMPILER, GRAMMAR & AI SAFETY FIREWALL
    # =========================================================================
    y += h2 + GAP
    h3 = 145
    b.add_tier_container(
        "T3", "TIER 3: CONTRACT COMPILER, PROMISE PIPELINING & AI PROMPT-INJECTION FIREWALL (crates/hyperii-hcs)",
        X, y, W, h3, "#B91C1C", "#FEF2F2", "#DC2626"
    )
    t3_nodes = [
        ("EBNF_Parser", "ISO/IEC 14977 EBNF Parser", "crates/hyperii-hcs • specs/ebnf", "Deterministic Contract Grammar"),
        ("Verbs_Engine", "5 Orthogonal Verbs", "GET • ACT • FLOW • SIGNAL • SYNC", "Closed Paradigm Unification"),
        ("BADP_DAG", "BADP Promise Pipelining", "PromiseRef(call_idx, field_tag)", "1-RTT Acyclic Dataflow DAG (ADR-009)"),
        ("Taint_Guard", "Wire-Level Tainted<T> Guard", "Prompt-Injection Firewall", "ADR-014 Untrusted LLM Taint Bit"),
        ("HITL_Gate", "Human-In-The-Loop Gate", "Cryptographic Authorization", "Halts Tainted Privilege Escalation"),
    ]
    for idx, (nid, title, sub, badge) in enumerate(t3_nodes):
        rx = 24 + idx * 348
        fill = "#FEE2E2" if nid in ("Taint_Guard", "HITL_Gate") else "#FFFFFF"
        b.add_node(nid, "T3", rx, 52, 316, 72, title, sub, badge, fill=fill, stroke="#DC2626", badge_color="#B91C1C")

    b.add_edge("Poison_Latch", "EBNF_Parser", "Validated Buffer", color="#DC2626", exit_pos=(0.5, 1.0), entry_pos=(0.5, 0.0))
    b.add_edge("EBNF_Parser", "Verbs_Engine", "Maps Verbs", color="#DC2626", exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))
    b.add_edge("Verbs_Engine", "BADP_DAG", "Builds DAG", color="#DC2626", exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))
    b.add_edge("BADP_DAG", "Taint_Guard", "Inspects Taint", color="#DC2626", exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))
    b.add_edge("Taint_Guard", "HITL_Gate", "Halts Untrusted LLM", color="#B91C1C", dashed=True, bidir=True, exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))

    # =========================================================================
    # TIER 4: ZERO-COPY POLY-MODAL WIRE CODEC
    # =========================================================================
    y += h3 + GAP
    h4 = 200
    b.add_tier_container(
        "T4", "TIER 4: ZERO-COPY POLY-MODAL WIRE CODEC & ARENA ENGINE (crates/hyperii-hes)",
        X, y, W, h4, "#047857", "#ECFDF5", "#059669"
    )
    b.add_node("HES_Router", "T4", 40, 82, 360, 78,
               "Poly-Modal Wire Codec Router",
               "crates/hyperii-hes (ADR-007)",
               "Negotiates Wire Layout Dynamically Per Link",
               fill="#D1FAE5", stroke="#059669", badge_color="#047857")
    b.add_node("HES_Aligned", "T4", 510, 44, 700, 42,
               "HES-Aligned — 64-Bit Cache-Line Word Aligned (1.55 ns/op Field Access)",
               badge="Default High-Throughput Mode • Zero Deserialization Overhead",
               stroke="#059669", badge_color="#047857")
    b.add_node("HES_Compact", "T4", 510, 96, 700, 42,
               "HES-Compact — Variable-Length Prefix-Free Huffman / LEB128 Packing",
               badge="Optimized for Low-Bandwidth BLE, IoT, and Satellite Links",
               stroke="#059669", badge_color="#047857")
    b.add_node("HES_Columnar", "T4", 510, 148, 700, 42,
               "HES-Columnar — SIMD Vectorized SoA Batch Analytical Slices",
               badge="Batch Telemetry, Rollups & Vectorized Inspection",
               stroke="#059669", badge_color="#047857")
    b.add_node("Arena_Cursor", "T4", 1320, 82, 400, 78,
               "Monotonic Arena Allocator",
               "Zero Heap Allocations (CONF-011)",
               "O(1) High-Water Mark & Bounds Verification",
               fill="#D1FAE5", stroke="#059669", badge_color="#047857")

    b.add_edge("BADP_DAG", "HES_Router", "Resolved DAG Payload", color="#059669", exit_pos=(0.5, 1.0), entry_pos=(0.5, 0.0))
    for mode, lbl in [("HES_Aligned", "Zero-Copy"), ("HES_Compact", "IoT/BLE"), ("HES_Columnar", "SIMD")]:
        b.add_edge("HES_Router", mode, lbl, color="#059669", exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))
        b.add_edge(mode, "Arena_Cursor", color="#059669", exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))

    # =========================================================================
    # TIER 5: POST-QUANTUM IDENTITY & FORWARD-SECURE TRUST
    # =========================================================================
    y += h4 + GAP
    h5 = 145
    b.add_tier_container(
        "T5", "TIER 5: POST-QUANTUM CRYPTOGRAPHIC IDENTITY & FORWARD-SECURE TRUST (crates/hyperii-crypto)",
        X, y, W, h5, "#4338CA", "#EEF2FF", "#4F46E5"
    )
    t5_nodes = [
        ("HGEI_Identity", "HGEI v3 Identity", "256-Bit BLAKE3 Key", "Bech32m hgei1... (ADR-002)"),
        ("Domain_Sep", "9-Domain Separation", "HYPERII-V3-* ASCII", "CONF-002 Context Lock"),
        ("XWing_KEM", "X-Wing PQ KEM", "ML-KEM-768 + X25519", "CNSA 2.0 Anti-HNDL"),
        ("ML_DSA_Sign", "PQ Digital Signatures", "ML-DSA-65 + Ed25519ph", "Dual-Auth Provenance"),
        ("Tree_KES", "Tree-KES Ratchet", "15m Past Key Zeroize", "Forward Secrecy (ADR-004)"),
        ("VM_GenID", "VM-GenID Guard", "Anti-Rollback Ratchet", "Snapshot Replay Defense"),
        ("HCAP_Tokens", "HCAP & CCBF", "Attenuated Capabilities", "Bloom Filter Revocation"),
        ("Bao_Chunk", "Bao Chunk Proofs", "64B Proof / 1 KiB Chunk", "Pre-Alloc DoS Shield"),
    ]
    for idx, (nid, title, sub, badge) in enumerate(t5_nodes):
        rx = 24 + idx * 216
        b.add_node(nid, "T5", rx, 52, 198, 72, title, sub, badge, stroke="#4F46E5", badge_color="#4338CA")
        if idx > 0:
            b.add_edge(t5_nodes[idx - 1][0], nid, color="#4F46E5", exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))

    b.add_edge("Arena_Cursor", "HGEI_Identity", "Serialized Slice", color="#4F46E5", exit_pos=(0.5, 1.0), entry_pos=(0.5, 0.0))

    # =========================================================================
    # TIER 6: MULTIPLEXED TRANSPORT & KERNEL-BYPASS INGRESS
    # =========================================================================
    y += h5 + GAP
    h6 = 145
    b.add_tier_container(
        "T6", "TIER 6: MULTIPLEXED TRANSPORT (crates/hyperii-hnx) & HARDWARE KERNEL-BYPASS (crates/hyperii-xdp)",
        X, y, W, h6, "#B45309", "#FFFBEB", "#D97706"
    )
    t6_nodes = [
        ("HNX_ShortHeader", "16B Short Header", "Flags•Path•Epoch•DCID•PN", "32B Total AEAD (ADR-005)"),
        ("CPCP_Pools", "4-Pool CPCP Credits", "P0 Ctrl • P1 RT • P2 • P3", "Head-of-Line Isolation"),
        ("DRR_Relay", "1 KiB DRR Relay", "Deficit Round-Robin", "Preemption Every 1024B"),
        ("Dual_Clock", "Dual Clock (HLC)", "Monotonic + Causal Time", "500 ms Drift Guard"),
        ("FLIP_Lease", "FLIP Lease Fencing", "Monotonic Generation ID", "Zombie Write Rejection"),
        ("HCache_Edge", "HCache Edge Cache", "Zero-Trust Blind Slices", "Encrypted Bao Verify"),
        ("AF_XDP_Driver", "Linux AF_XDP Driver", "crates/hyperii-xdp UMEM", "100 Mpps Line-Rate Bypass"),
    ]
    for idx, (nid, title, sub, badge) in enumerate(t6_nodes):
        rx = 24 + idx * 246
        fill = "#FEF3C7" if nid == "AF_XDP_Driver" else "#FFFFFF"
        b.add_node(nid, "T6", rx, 52, 228, 72, title, sub, badge, fill=fill, stroke="#D97706", badge_color="#B45309")
        if idx > 0:
            b.add_edge(t6_nodes[idx - 1][0], nid, color="#D97706", exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))

    b.add_edge("Bao_Chunk", "HNX_ShortHeader", "Verified 1 KiB Flights", color="#D97706", exit_pos=(0.5, 1.0), entry_pos=(0.5, 0.0))

    # =========================================================================
    # TIER 7: DECENTRALIZED DISCOVERY & MESH ROUTING
    # =========================================================================
    y += h6 + GAP
    h7 = 145
    b.add_tier_container(
        "T7", "TIER 7: DECENTRALIZED DISCOVERY & NON-PLANAR MESH ROUTING (crates/hyperii-hds-hnr)",
        X, y, W, h7, "#0F766E", "#F0FDFA", "#0D9488"
    )
    t7_nodes = [
        ("NAT_Matrix", "RFC 5780 2D NAT Matrix", "Mapping & Filtering Detection", "2-Hop Oblivious Relay Fallback"),
        ("GP_GFR_Router", "GP-GFR Geometric Routing", "Gravity-Pressure Greedy-Face", "Escapes Voids w/o Planar Graphs"),
        ("Sphinx_Onion", "Sphinx 256B Onion Mixnet", "Multi-Hop Privacy Wrapping", "Zero Intermediate Metadata Leak"),
        ("Kademlia_DHT", "Sovereign Kademlia DHT", "Decentralized Peer Discovery", "Self-Certifying Routing Tables"),
        ("Mesh_Healing", "Self-Healing Mesh & DTN", "Delta-CRDTs & Custody Store", "Autonomous Link Failover"),
    ]
    for idx, (nid, title, sub, badge) in enumerate(t7_nodes):
        rx = 24 + idx * 348
        b.add_node(nid, "T7", rx, 52, 316, 72, title, sub, badge, stroke="#0D9488", badge_color="#0F766E")
        if idx > 0:
            b.add_edge(t7_nodes[idx - 1][0], nid, color="#0D9488", exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))

    b.add_edge("AF_XDP_Driver", "NAT_Matrix", "Line-Rate Ingress Frames", color="#0D9488", exit_pos=(0.5, 1.0), entry_pos=(0.5, 0.0))

    # =========================================================================
    # TIER 8: SANDBOXED RUNTIME, CONSENSUS & CHAOS SIMULATION
    # =========================================================================
    y += h7 + GAP
    h8 = 145
    b.add_tier_container(
        "T8", "TIER 8: SANDBOXED WASM RUNTIME, CONSENSUS, ARCHIVES & CHAOS SIMULATOR (hyperii-wasm & hyperii-sim)",
        X, y, W, h8, "#A16207", "#FEFCE8", "#CA8A04"
    )
    t8_nodes = [
        ("Wasm_Runtime", "Wasm Micro-Kernel", "crates/hyperii-wasm", "Isolated Plugin Execution"),
        ("Fuel_Limiter", "Deterministic Fuel", "Page Clamp & Gas Meter", "Infinite-Loop DoS Shield"),
        ("FROST_SMR", "FROST-BFT Asym SMR", "Threshold BFT Consensus", "Succinct BLS Proofs"),
        ("ZK_Rollup", "Recursive ZK-Rollups", "SNARK Batch Aggregation", "Cross-Shard Settlement"),
        ("Bao_Archives", "Merkle-Bao Archives", "Decentralized Pinning", "PQ Cold State Integrity"),
        ("Chaos_Sim", "Chaos Simulator", "crates/hyperii-sim", "300-Stage PRNG Invariants"),
    ]
    for idx, (nid, title, sub, badge) in enumerate(t8_nodes):
        rx = 24 + idx * 288
        b.add_node(nid, "T8", rx, 52, 268, 72, title, sub, badge, stroke="#CA8A04", badge_color="#A16207")
        if idx > 0:
            b.add_edge(t8_nodes[idx - 1][0], nid, color="#CA8A04", exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))

    b.add_edge("Mesh_Healing", "Wasm_Runtime", "Routed State Payloads", color="#CA8A04", exit_pos=(0.5, 1.0), entry_pos=(0.5, 0.0))

    # =========================================================================
    # TIER 9: ADVANCED PHYSICAL & QUANTUM SUBSTRATES (STAGES 100 TO 300)
    # =========================================================================
    y += h8 + GAP
    h9 = 150
    b.add_tier_container(
        "T9", "TIER 9: EXTREME PHYSICAL, INTER-PLANETARY & QUANTUM SUBSTRATES (STAGES 100–300)",
        X, y, W, h9, "#0E7490", "#ECFEFF", "#0891B2"
    )
    t9_nodes = [
        ("LEO_Constellation", "LEO Satellite ISL", "Ephem Track & Doppler Sync", "Space-Ground Handover"),
        ("Turbulence_Mit", "Scintillation Mitigation", "Adaptive Wavefront Optics", "Phase-Screen Compensation"),
        ("Soliton_Waveguide", "Soliton Kerr Waveguide", "Non-Linear Dispersion Comp", "Phase-Matched Optical Path"),
        ("Anyon_Memory", "Anyon Braiding Memory", "Cryogenic Nanowire (SNAM)", "Real-Time Syndrome Decode"),
        ("Stage299_SNMU", "Stage 299: SNMU Engine", "Universal Circuit Synthesis", "CONF-281 • ADR-530 • 240B"),
        ("Stage300_HAMU", "Stage 300: HAMU Fabric", "Optical Frequency Comb", "CONF-282 • ADR-531 • 240B"),
    ]
    for idx, (nid, title, sub, badge) in enumerate(t9_nodes):
        rx = 24 + idx * 288
        fill = "#CFFAFE" if idx >= 4 else "#FFFFFF"
        b.add_node(nid, "T9", rx, 52, 268, 76, title, sub, badge, fill=fill, stroke="#0891B2", badge_color="#0E7490")
        if idx > 0:
            b.add_edge(t9_nodes[idx - 1][0], nid, color="#0891B2", exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))

    b.add_edge("Chaos_Sim", "LEO_Constellation", "Verified Chaos-Free Streams", color="#0891B2", exit_pos=(0.5, 1.0), entry_pos=(0.5, 0.0))

    # =========================================================================
    # TIER 10: ENTERPRISE CONFORMANCE, FORMAL PROOFS & DEPLOYMENT
    # =========================================================================
    y += h9 + GAP
    h10 = 155
    b.add_tier_container(
        "T10", "TIER 10: FORMAL PROOFS, CLOUD OBSERVABILITY & ENTERPRISE CONFORMANCE (hyperii-cli, specs/, deploy/)",
        X, y, W, h10, "#065F46", "#ECFDF5", "#059669"
    )
    t10_nodes = [
        ("CLI_Certify", "hyperii certify (CLI)", "crates/hyperii-cli", "282 / 282 Gates PASSED"),
        ("CLI_Vectors", "hyperii verify-vectors", "specs/wire-vectors", "TV-1..TV-4 Exact Match"),
        ("Stage_Runners", "300 Stage Runners", "snmu latch • hamu latch", "< 10.0 ms Latency SLO"),
        ("Formal_Proofs", "Formal Specs (specs/)", "TLA+ • Kani • Tamarin", "531 ADRs & IETF Draft-03"),
        ("Deploy_OTel", "Cloud & OTel (deploy/)", "Distroless OCI • K8s HPA", "Keyed BLAKE3 W3C Trace"),
        ("Verify_All", "scripts/verify-all.ps1", "9/9 Enterprise Gates", "1,941 Tests • 0 Warnings"),
    ]
    for idx, (nid, title, sub, badge) in enumerate(t10_nodes):
        rx = 24 + idx * 288
        fill = "#D1FAE5" if nid in ("CLI_Certify", "Verify_All") else "#FFFFFF"
        b.add_node(nid, "T10", rx, 52, 268, 78, title, sub, badge, fill=fill, stroke="#059669", badge_color="#065F46")
        if idx > 0:
            b.add_edge(t10_nodes[idx - 1][0], nid, color="#059669", exit_pos=(1.0, 0.5), entry_pos=(0.0, 0.5))

    b.add_edge("Stage300_HAMU", "CLI_Certify", "240B Keyed BLAKE3 MAC Latch", color="#059669", exit_pos=(0.5, 1.0), entry_pos=(0.5, 0.0))

    # Footer / Milestone Callout
    y += h10 + 36
    footer_id = b.add_banner(
        X, y, W, 58,
        "MILESTONE SEAL: 300-STAGE ARCHITECTURE & 9-BIT CONFORMANCE ERA GATE (PHASE 141 COMPLETE)",
        "Core Private Repository: https://github.com/NimnaOfficial/HyperII-Core-Private.git  |  Next Horizons: Phase 142+ FPGA SmartNICs, LEO Orbital Flight Trials, IETF RFC Track"
    )
    b.add_edge("Verify_All", footer_id, "Sealed Verification Receipt", color="#0F172A", exit_pos=(0.5, 1.0), entry_pos=(0.8, 0.0))

    overlaps = b.check_overlaps()
    if overlaps:
        raise RuntimeError(f"Detected overlapping bounding boxes: {overlaps}")

    xml_str = b.to_xml()
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        f.write(xml_str)

    print(f"[SUCCESS] Generated native draw.io file: {OUT_PATH}")
    print(f"Canvas height: {y + 80} px, width: {b.width} px")
    print(f"Total containers: {len(b.containers)}, total nodes: {len(b.nodes)}, total cells: {len(b.cells)}")
    print("Bounding box overlap check: 0 overlaps!")


if __name__ == "__main__":
    build_architecture()
