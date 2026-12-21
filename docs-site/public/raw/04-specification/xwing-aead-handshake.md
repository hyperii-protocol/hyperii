---
source_url: "https://hyperii.pages.dev/04-specification/xwing-aead-handshake/"
markdown_url: "https://hyperii.pages.dev/raw/04-specification/xwing-aead-handshake.md"
title: "X-Wing Post-Quantum & AEAD Handshake"
section: "Protocol Specification"
version: "3.1.0"
description: "Technical specification of HyperII's Layer 1 hybrid X-Wing (ML-KEM-768 + X25519) key encapsulation, Proof-of-Possession, and ChaCha20-Poly1305 key schedule."
---

> **Plain-English Summary**
**Why HyperII uses two locks instead of one:** Classical encryption (`X25519`) is fast and battle-tested today, while lattice cryptography (`ML-KEM-768`) resists future quantum computers. **X-Wing** combines both into a single hybrid handshake—so an attacker would have to break **both** classical elliptic-curve math **and** post-quantum lattice math to read your traffic.

## 1. Handshake Overview & Threat Model

### What "Harvest Now, Decrypt Later" Means
Adversaries can record encrypted network traffic today and store it cheaply until sufficiently powerful quantum computers arrive years from now. By negotiating hybrid **X-Wing (`ML-KEM-768 + X25519`)** keys inside Layer 1, every HyperII session is quantum-resistant from day one—even across untrusted networks or classical TLS proxies.

### Handshake Flow Diagram

```text
Client (@hyperii/client WASM / Rust)                          Server (crates/hyperii)
   │                                                               │
   │ ◀─── Server X-Wing Encapsulation Key (1,216 bytes) ────────── │ (ML-KEM-768 ek + X25519 pk)
   │                                                               │
   ├─ 1. Encapsulate fresh X-Wing shared secret (32B SS)           │
   ├─ 2. Sign fresh transcript Proof-of-Possession (Ed25519)       │
   │ ──── Client X-Wing Ciphertext (1,120 bytes) + PoP ──────────▶ │
   │                                                               ├─ 3. Decapsulate X-Wing ciphertext → same 32B SS
   │                                                               ├─ 4. Verify Ed25519 PoP & derive peer HgeiV3
   ├─ 5. Derive directional c2s / s2c keys via keyed BLAKE3 ──────▶├─ 5. Install matching directional c2s / s2c keys
   │                                                               │
   │ ◀════════════ ChaCha20-Poly1305 AEAD Frames (32B OH) ═══════▶ │
```

---

## 2. Exact Cryptographic Primitives & Sizes

| Component | Algorithm / Standard | Exact Size | Purpose |
| :--- | :--- | :---: | :--- |
| **Hybrid PQ KEM** | **X-Wing** (`ML-KEM-768` FIPS 203 + `X25519`) | `1,216 B` pubkey / `1,120 B` ciphertext | Quantum-resistant + classical shared secret |
| **Identity & PoP Signing** | **Ed25519** (RFC 8032) | `32 B` pubkey / `64 B` signature | Binds session transcript to `HgeiV3` identity |
| **Key Derivation (KDF)** | **BLAKE3** domain-separated KDF (`9` ASCII domains) | `32 B` directional keys | Prevents cross-protocol / cross-direction key reuse |
| **Frame Encryption (AEAD)** | **`ChaCha20-Poly1305`** (RFC 8439) | `16 B` tag (`32 B` total with header) | Confidentiality + 1-bit tamper rejection |
| **Memory Hygiene** | `zeroize` on drop | Ephemeral secrets wiped | Minimizes residual key exposure in RAM |

### Directional Key Isolation (`c2s` vs. `s2c`)
Client-to-server (`c2s`) and server-to-client (`s2c`) frames use **strictly separate derived keys and independent monotonic packet counters**. A reflection attack attempting to bounce a client's own encrypted packet back at the client fails AEAD tag verification immediately ([`AEAD_TAG_FAIL`](/05-errors/aead-tag-fail/)).

---

## 3. Minimal Handshake Example (`@hyperii/client`)

```ts

const client = await HyperIIClient.create({ dcid: 777n });
const server = await HyperIIClient.create({ dcid: 777n });

// 1. Server exports its 1,216-byte X-Wing encapsulation key
const serverEk = server.handshakePublicKey();

// 2. Client encapsulates and produces the 1,120-byte X-Wing ciphertext
const ciphertext = client.initiateHandshake(serverEk);

// 3. Server decapsulates and installs matching directional session keys
server.completeHandshake(ciphertext);

// 4. Both sides can now exchange ChaCha20-Poly1305 AEAD frames!
const frame = client.sealFrame({
  trafficClass: TrafficClass.RealtimeRpc,
  flipKey: 0n,
  fencingToken: 0n,
  opId: 1n,
  payload: new TextEncoder().encode('quantum-safe hello'),
});
const opened = new TextDecoder().decode(server.openFrame(frame));
```

---

## 4. Common Handshake Pitfalls

- **Mismatched `dcid` values:** Both peers must bind the same 64-bit `dcid` for the connection.
- **Skipping `dispose()` in long-lived test loops:** In browser/Node apps that spin up many short-lived sessions, call `client.dispose()` when closing a session to release WASM linear memory cleanly.
- **Proxy tampering with raw binary bytes:** Ensure proxies disable gzip and buffering—see [Nginx & TLS Hardening](/03-guides/nginx-tls-hardening/).

## Related Documentation
- Wire header layout: [HES-Aligned v3 Wire Format](/04-specification/wire-format/)
- Error troubleshooting: [`AEAD_TAG_FAIL`](/05-errors/aead-tag-fail/)
