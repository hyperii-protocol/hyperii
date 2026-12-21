---
source_url: "https://hyperii.pages.dev/05-errors/replay-dropped/"
markdown_url: "https://hyperii.pages.dev/raw/05-errors/replay-dropped.md"
title: "REPLAY_DROPPED"
section: "Error Catalog"
version: "3.1.0"
description: "Layer 2 anti-replay error explaining how HyperII's 64-packet sliding window detects and drops duplicated or out-of-window wire frames automatically."
---

**Layer:** Layer 2 — Wire Anti-Replay  
**Severity:** Medium (Replay attack or severe network duplication)  
**State Mutation:** **Zero**

## 1. What Happened (Plain English)

An incoming encrypted packet carried a sequence number that the server has already processed (or that arrived too late behind newer packets). HyperII discarded the duplicate packet so captured traffic cannot be replayed.

## 2. Exact Wire / Runtime Trigger

The decrypted frame's `packet_number` either already had its bit set in the **64-packet sliding anti-replay window** or fell below `highest_seen_pn - 63`. Common triggers:

- **Captured Frame Replay:** An attacker recorded valid encrypted bytes on the wire and re-injected them.
- **Extreme Packet Reordering (`> 64` frames):** A severely delayed packet on a lossy link arrived outside the 64-packet sliding window.

## 3. How to Fix (Client & Server)

- **Client:** Never re-send previously encrypted ciphertext bytes when retrying an application request. Always call `sealFrame(...)` to mint a fresh monotonic `packet_number` carrying the same **FLIP** idempotency key.
- **Server:** No change required during security audits — `REPLAY_DROPPED` confirms Layer 2 anti-replay is working as designed.

## 4. How to Verify the Fix

- Trigger a legitimate application retry and confirm it advances the wire `packet_number` while returning `FLIP_DEDUPLICATED` (not `REPLAY_DROPPED`).
- Confirm replay-attack tests increment the `REPLAY_DROPPED` counter with zero duplicate database commits.
