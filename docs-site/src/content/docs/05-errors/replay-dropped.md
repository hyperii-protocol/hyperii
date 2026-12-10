---
title: REPLAY_DROPPED
description: Root cause and handling for Layer 2 64-packet sliding anti-replay window rejections.
---

**Layer:** Layer 2 — Wire Anti-Replay  
**Severity:** Medium (Replay attack or severe network duplication)  
**State Mutation:** **Zero**

## Meaning

`REPLAY_DROPPED` indicates that an incoming encrypted frame carried a `packet_number` that has **already been accepted** or falls behind the active **64-packet sliding anti-replay window**.

## Common Causes

1. **Captured Frame Replay Attack:** An attacker recorded a valid encrypted frame on the wire and re-injected it to repeat an authenticated action.
2. **Extreme Packet Reordering (> 64 frames):** On lossy UDP/DTN links, a severely delayed packet arrived more than 64 sequence numbers behind the highest accepted packet.

## Operator Remediation

- **Security Audits:** Expected behavior when testing wire-level replay bursts; verify counter increments in Grafana/Prometheus dashboards.
- **Application Retries:** Legitimate client retries must always seal a **new** monotonic packet number carrying the same **FLIP** idempotency lease nonce — never re-transmit raw historical ciphertext bytes.
