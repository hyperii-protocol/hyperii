---
source_url: "https://hyperii.pages.dev/05-errors/aead-tag-fail/"
markdown_url: "https://hyperii.pages.dev/raw/05-errors/aead-tag-fail.md"
title: "AEAD_TAG_FAIL"
section: "Error Catalog"
version: "3.1.0"
description: "Root cause, security interpretation, and remediation for Layer 1 ChaCha20-Poly1305 authentication failures."
---

**Layer:** Layer 1 — Post-Quantum Wire Armor  
**Severity:** High (Active tampering or key desynchronization)  
**State Mutation:** **Zero** (frame dropped prior to replay-window advance or deserialization)

## 1. What Happened (Plain English)

HyperII detected that an incoming encrypted message was modified in transit or sealed with the wrong session key. The message was dropped immediately before any application code or database query ran.

## 2. Exact Wire / Runtime Trigger

Constant-time **ChaCha20-Poly1305** (RFC 8439) verification failed over the frame's `16-byte` AAD header, encrypted payload, and `16-byte` Poly1305 authentication tag. Common triggers:

- **Active MITM / Bit Flip:** A proxy (such as Burp Suite) or network attacker flipped one or more bits in the encrypted binary frame.
- **Mismatched Session Epoch:** The client sent a frame encrypted under a stale or restarted handshake session.
- **Proxy Payload Mutation:** A misconfigured reverse proxy applied compression or text transcoding to binary WebSocket frames.

## 3. How to Fix (Client & Server)

- **Client:** Re-establish a clean X-Wing session (`await HyperIIClient.create()`) if the upstream server restarted or network corruption broke synchronization.
- **Server / Proxy:** Confirm your reverse proxy follows [Nginx & TLS Hardening](/03-guides/nginx-tls-hardening/) (`gzip off`, `proxy_buffering off`, raw binary WebSocket passthrough). If isolated to a single external attacker IP, block that source at your edge WAF — active sessions remain unaffected.

## 4. How to Verify the Fix

- Confirm normal traffic roundtrips with zero `AEAD_TAG_FAIL` increments in your OpenTelemetry/Prometheus metrics.
- Confirm golden vector validation passes locally (`hyperii verify-vectors`).
