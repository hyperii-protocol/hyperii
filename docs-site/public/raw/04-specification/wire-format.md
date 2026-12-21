---
source_url: "https://hyperii.pages.dev/04-specification/wire-format/"
markdown_url: "https://hyperii.pages.dev/raw/04-specification/wire-format.md"
title: "HES-Aligned v3 Wire Format"
section: "Protocol Specification"
version: "3.1.0"
description: "Normative specification of HyperII's 32-byte compact wire envelope (16-byte HNX header + 16-byte Poly1305 tag), 64-byte aligned HES-Aligned v3, and CPCP lanes."
---

> **Plain-English Summary**
**Why HyperII is so fast on the wire:** Standard JSON repeats field names like `"timestamp":` and `"user_id":` on every single message and forces the CPU to parse text character by character. HyperII uses a fixed **16-byte header + 16-byte authentication tag (`32 bytes` total overhead)** and **64-byte aligned binary offsets** so servers validate and read fields directly in place without copying memory.

## 1. The 32-Byte Compact Wire Envelope (`HNX v3`)

Every encrypted application frame traveling over HyperII carries an exact, constant **32 bytes** of wire framing and authentication overhead:

```text
Byte Offset:  0       1       2..3         4..11              12..15           16..(16+N-1)           (16+N)..(31+N)
            ┌───────┬───────┬────────────┬──────────────────┬────────────────┬──────────────────────┬────────────────────┐
Field:      │ Flags │ Path  │ Key Epoch  │ DCID (64-bit)    │ Truncated PN   │ Encrypted Payload    │ Poly1305 AEAD Tag  │
Size:       │  1 B  │  1 B  │    2 B     │       8 B        │      4 B       │        N B           │        16 B        │
            └───────┴───────┴────────────┴──────────────────┴────────────────┴──────────────────────┴────────────────────┘
            ◀────────────── 16-Byte HnxShortHeaderV3 (AAD) ────────────────▶                          ◀── 16-Byte Tag ───▶
                                                                             Total Overhead = 16 B + 16 B = 32 Bytes
```

### Byte-by-Byte Breakdown of `HnxShortHeaderV3` (`16 Bytes`)
- **Byte `0` (`Flags`):** Bit `7..6` = `0b01` identifies Short Header form (`HNX_FLAG_SHORT_HEADER_MASK = 0x40`); lower bits encode CPCP priority class (`P0`..`P3`) and control markers.
- **Byte `1` (`Path ID`):** Identifies the active network path for seamless multipath / mobility migration.
- **Bytes `2..3` (`Key Epoch`, big-endian `u16`):** Tracks forward-secure key rotation epochs without dropping the connection.
- **Bytes `4..11` (`DCID`, big-endian `u64`):** 64-bit Destination Connection ID used by `hyperii-xdp` for constant-time multi-queue RSS steering.
- **Bytes `12..15` (`Truncated PN`, big-endian `u32`):** Monotonic packet number fed into the Layer 1 `ChaCha20-Poly1305` nonce AND the Layer 2 64-packet sliding anti-replay window.
- **Associated Authenticated Data (AAD):** All 16 header bytes are bound directly as AAD into the Poly1305 tag—mutating even 1 header bit triggers [`AEAD_TAG_FAIL`](/05-errors/aead-tag-fail/).

---

## 2. Inside the Payload: `HES-Aligned v3` Zero-Copy Arena

### Plain-English Explanation
Instead of scanning through curly braces `{ ... }` and quotes `"..."` like JSON, `HES-Aligned v3` places fixed-size fields at known byte offsets and appends variable-length byte slices sequentially in a **monotonic arena**.

### Security Guarantee (`HesArenaVerifier`)
Traditional binary parsers suffer from infinite pointer loops, overlapping slices, and integer-overflow heap crashes. HyperII's `HesArenaVerifier` validates every incoming buffer in **a single O(n) forward pass**:
1. Checks total buffer length against fixed struct header bounds.
2. Verifies every slice pointer `(offset, len)` advances a **strictly monotonic `high_water_mark`** cursor (`offset >= high_water_mark` and `offset + len <= buffer.len()`).
3. Guarantees **zero overlapping slices**, **zero pointer cycles**, and **zero heap allocations** before returning a borrowed `HesStructView`.

---

## 3. 4-Tier `CPCP` Traffic Priority Lanes

| Class Value | Enum Name | Lane | Typical Workload |
| :---: | :--- | :---: | :--- |
| `0` | `TrafficClass::Control` | **`P0`** | Handshakes, health probes, 512 B `CCBF` instant revocations |
| `1` | `TrafficClass::RealtimeRpc` | **`P1`** | Low-latency RPC calls, real-time notifications |
| `2` | `TrafficClass::Interactive` | **`P2`** | User form submissions, UI mutations (`FLIP` fenced) |
| `3` | `TrafficClass::Bulk` | **`P3`** | Large streaming exports (e.g., 50 MiB archive downloads) |

---

## 4. Verifying Wire Conformance Locally

Run the normative golden wire test vectors (`TV-2` checks the exact 16-byte `HnxShortHeaderV3` hex `49020007a1b2c3d4e5f60718000186a0`, and `TV-3` verifies the monotonic `HES-Aligned v3` cursor):

```bash
hyperii verify-vectors
```

## Related Documentation
- Key exchange & encryption: [X-Wing & AEAD Handshake](/04-specification/xwing-aead-handshake/)
- Frozen byte test vectors: [Golden Conformance Vectors](/04-specification/conformance-vectors/)
