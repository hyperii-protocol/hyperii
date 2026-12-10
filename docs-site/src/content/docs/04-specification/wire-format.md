---
title: HES-Aligned v3 Wire Format
description: Normative byte-level specification for HyperII v3.0 compact 32-byte wire overhead, aligned binary framing, and 4-tier CPCP traffic classes.
---

**HES-Aligned v3 (HyperII Efficient Serialization)** is a fixed-alignment, zero-copy binary framing format engineered for deterministic constant-time parsing (`1.55 ns/op`) with zero heap allocations on hot paths.

## Compact Frame Envelope (32 Bytes Total Overhead)

Every sealed HyperII application frame consists of three contiguous regions:

| Byte Range | Size | Field | Protection |
| :--- | :---: | :--- | :--- |
| `[0..16)` | `16 B` | Compact Frame Header (`version`, `flags`, `traffic_class`, `key_epoch`, `packet_number`, `payload_len`) | Authenticated as ChaCha20-Poly1305 **AAD** |
| `[16..16+N)` | `N B` | HES-Aligned v3 Application Payload | Encrypted ciphertext (`ChaCha20`) |
| `[16+N..32+N)` | `16 B` | **Poly1305** Authentication Tag (RFC 8439) | Constant-time MAC verification |

Total per-frame wire overhead is **strictly `32 bytes`** (`16-byte` compact header + `16-byte` Poly1305 tag).

## 4-Tier CPCP Traffic Classes

The `traffic_class` header field maps every frame to one of four strict priority lanes:

| Lane | Enum Value | Purpose | Scheduling Guarantee |
| :--- | :---: | :--- | :--- |
| **`P0`** | `Control` (`0`) | Handshakes, key rotation, `512 B` CCBF revocation broadcasts | Strict preemptive priority |
| **`P1`** | `Interactive` (`1`) | User clicks, authenticated mutations, HITL approvals | Never starved by bulk streams |
| **`P2`** | `Standard` (`2`) | Routine feeds, search queries, paginated reads | Fair weighted queuing |
| **`P3`** | `Bulk` (`3`) | Large streaming exports (`50 MiB+` archives, telemetry sync) | Yielding background lane (`2.254 MiB` RAM) |

## Zero-Copy Validation Invariants

- All multi-byte integers are encoded in **little-endian** order with natural alignment (zero implicit struct padding).
- Frames exceeding configured maximum payload bounds or carrying invalid magic/version headers are rejected prior to AEAD decryption or allocation.
- Every protocol descriptor in `hyperii-hes` is verified at compile time with fixed size assertions and `#![forbid(unsafe_code)]`.
