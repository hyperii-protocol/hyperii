---
title: AEAD_TAG_FAIL
description: Root cause, security interpretation, and remediation for Layer 1 ChaCha20-Poly1305 authentication failures.
---

**Layer:** Layer 1 — Post-Quantum Wire Armor  
**Severity:** High (Active tampering or key desynchronization)  
**State Mutation:** **Zero** (frame dropped prior to replay-window advance or deserialization)

## Meaning

`AEAD_TAG_FAIL` occurs when constant-time **ChaCha20-Poly1305** (RFC 8439) verification fails over a received HyperII frame's `16-byte` AAD header, encrypted payload, and `16-byte` Poly1305 tag.

## Common Causes

1. **Active MITM / Hex Tampering:** An intermediary proxy (such as Burp Suite) flipped one or more bits in the encrypted WebSocket/binary frame.
2. **Mismatched Session Epoch:** The client and server drifted across a key rotation boundary or sent a frame encrypted under an abandoned handshake session.
3. **Proxy Payload Modification:** A misconfigured reverse proxy altered binary WebSocket frames (for example, attempting text transcoding or compression).

## Operator Remediation

- **If triggered by a single external IP or test proxy:** Expected security defense — HyperII dropped the tampered frame cleanly without crashing the session manager. Monitor structured logs for repeated probing.
- **If affecting legitimate browsers globally:** Verify Nginx/CDN proxy rules follow [Nginx & TLS Hardening](/03-guides/nginx-tls-hardening/) (`gzip off`, binary WebSocket passthrough, no buffering).
- **Client Recovery:** Trigger a fresh X-Wing handshake via `new HyperIIClient(...)` if a session experienced network corruption across a proxy restart.
