---
title: HCapTokenV3 & Offline WASM Attenuation
description: Issue holder-of-key cryptographic capabilities bound to HgeiV3 identities and delegate narrower child tokens offline inside WebAssembly.
---

HyperII v3.0 replaces stealable bearer tokens (JWT/OAuth2) with **`HCapTokenV3`** — a **Holder-of-Key cryptographic capability** bound directly to the holder's self-certifying **`HgeiV3`** identity.

## Why Bearer Tokens Fail

If a bearer JWT leaks through a compromised proxy, browser extension, or log file, any remote attacker can replay that token from a different host until expiration.

## Holder-of-Key Enforcement (`HgeiV3`)

Every `HCapTokenV3` embeds the recipient's `audience_hgei` derived from their X-Wing/Ed25519 session keys. On every privileged frame, the server verifies:

1. The token's Ed25519 signature chain back to the trusted issuer.
2. That the active session's cryptographic `HgeiV3` **exactly matches** the leaf capability's `audience_hgei`.
3. That the requested opcode is permitted by the capability's attenuated scope and cost budget.
4. That no token ID in the delegation chain appears in the **512-byte CCBF** revocation filter.

If an attacker steals the serialized token and replays it from another host (for example, from an external attacker session), verification fails immediately with **`HCAP_HOLDER_MISMATCH`** (`74.31 µs/op`).

## Offline WASM Attenuation (Zero Round-Trips)

An authenticated holder can mint a strictly narrower **child capability** locally inside the browser's `@hyperii/client` WebAssembly sandbox without calling the server:

- **Monotonic Narrowing Only:** A child token can only *restrict* allowed opcodes (e.g., from `admin:read+write` to `editorial:read`), *lower* the maximum cost budget, or *shorten* the expiry timestamp.
- **Anti-Escalation Proof:** Any attempt to widen permissions, extend expiry, or forge a parent signature fails deterministic chain verification on the server.
- **Delegation Binding:** The parent signs the child token targeting the delegate's `HgeiV3`, so the child token is also holder-bound.

Continue to [CCBF Instant Revocation](/03-guides/ccbf-instant-revocation/) to see how delegated chains are revoked globally in sub-millisecond time.
