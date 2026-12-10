---
title: X-Wing Post-Quantum & AEAD Handshake
description: Cryptographic specification of the hybrid X-Wing (ML-KEM-768 + X25519) key exchange, Proof-of-Possession binding, HgeiV3 identity derivation, and ChaCha20-Poly1305 AEAD.
---

HyperII v3.0 protects every session against both classical and future quantum adversaries ("Harvest-Now, Decrypt-Later") using the **X-Wing hybrid Key Encapsulation Mechanism** paired with **ChaCha20-Poly1305 AEAD** (RFC 8439).

## Cryptographic Primitives

| Function | Algorithm | Standard / Security Basis |
| :--- | :--- | :--- |
| **Hybrid KEM** | **X-Wing** (`ML-KEM-768` + `X25519`) | NIST FIPS 203 lattice KEM + RFC 7748 ECDH |
| **Authenticated Encryption** | **ChaCha20-Poly1305** | RFC 8439 (`256-bit` key, `96-bit` nonce, `128-bit` tag) |
| **Identity & Enclave Signatures** | **Ed25519** | RFC 8032 constant-time Edwards-curve signatures |
| **KDF, Transcript & FLIP Hashing** | **BLAKE3** | Keyed & domain-separated `256-bit` hashing |
| **Human-Readable Identity Encoding** | **Bech32m** (`HgeiV3`) | BIP-350 error-detecting identity encoding |

## Session Establishment Sequence

1. **Identity Binding (`HgeiV3`):** Both client and server derive their self-certifying `HgeiV3` directly from their transport and handshake public keys via domain-separated BLAKE3 hashing.
2. **ClientHello + Proof-of-Possession:** The client generates ephemeral X-Wing encapsulation keys and attaches an Ed25519 Proof-of-Possession (PoP) signature binding the client's `HgeiV3` to the handshake transcript.
3. **ServerHello + X-Wing Encapsulation:** The server validates the client PoP, encapsulates a hybrid shared secret combining both `ML-KEM-768` and `X25519` secrets, signs the transcript, and returns `ServerHello`.
4. **Directional Key Schedule:** Both endpoints derive independent transmit (`tx`) and receive (`rx`) `ChaCha20-Poly1305` keys via domain-separated BLAKE3 KDF, initializing monotonic packet numbers (`pn = 0`) and the 64-packet sliding anti-replay window.

## Nonce & Key-Epoch Safety

- Nonces are derived deterministically from the monotonic `packet_number` and `key_epoch` — never randomly generated on the wire, eliminating nonce reuse risk.
- Any single-bit mutation in the `16-byte` AAD header, ciphertext, or `16-byte` Poly1305 tag fails verification in constant time (`AEAD_TAG_FAIL`) without advancing the replay window.
