---
source_url: "https://hyperii.pages.dev/03-guides/hcap-offline-delegation/"
markdown_url: "https://hyperii.pages.dev/raw/03-guides/hcap-offline-delegation.md"
title: "HCapTokenV3 & Offline WASM Attenuation"
section: "Engineering Guides"
version: "3.1.0"
description: "Replace stealable bearer JWTs with holder-of-key HCapTokenV3 capabilities bound to HgeiV3 identities and monotonic offline WebAssembly attenuation."
---

> **Plain-English Summary**
**Why bearer tokens break:** If an attacker steals a normal JWT from browser storage or logs, they can immediately replay it from their own laptop. **HyperII `HCapTokenV3`** locks every permission token cryptographically to the specific device/session identity (`HgeiV3`)—and lets apps mint **strictly narrower** temporary sub-tokens completely offline inside WebAssembly.

## 1. Plain-English Analogy & Why Bearer JWTs Fail

### Everyday Analogy
- A **traditional JWT** is like a **movie ticket**: whoever holds the paper stub walks right into the theater, even if they stole it from someone's pocket.
- An **`HCapTokenV3`** is like a **passport-bound boarding pass**: the gate checks that the cryptographic passport (`HgeiV3`) presenting the pass matches the exact name printed inside the signed pass. Even if a thief copies the pass byte-for-byte, the gate rejects them instantly.
- **Offline Attenuation** is like writing a **signed, single-purpose guest pass** for an assistant (*"You may ONLY read folder #4, max 5 calls, expires in 60 seconds"*) without phoning corporate headquarters—and the assistant can never cross out your limits to give themselves write access.

---

## 2. How Holder-of-Key Binding & Delegation Work

```text
Authority Root Token (Audience = User HgeiV3, Ops = [READ, WRITE, DELETE], Budget = 100)
   │
   ├─[Offline inside Browser WASM — Zero Server Roundtrip!]
   │  client.attenuateCapabilityOffline(subsetOps=[READ], narrowerBudget=5, narrowerExpiry=60s)
   ▼
Child HCapTokenV3 (Audience = Sub-Agent HgeiV3, Ops = [READ], Budget = 5)
   │
   ├── Sub-Agent presents token over its own HgeiV3 session ──▶ Verified (Allowed: READ only)
   ├── Sub-Agent attempts WRITE or DELETE                    ──▶ Rejected (Escalation blocked!)
   └── Attacker steals token & replays from Attacker HgeiV3  ──▶ Rejected (HCAP_HOLDER_MISMATCH)
```

### The Three Non-Negotiable Cryptographic Rules
1. **Strict Holder Binding (`HgeiV3`):** The server derives the authenticated peer's `HgeiV3` directly from the completed Layer 1 X-Wing + Proof-of-Possession handshake and verifies it equals the token's `audience_hgei`. Any mismatch fails immediately with [`HCAP_HOLDER_MISMATCH`](/05-errors/hcap-holder-mismatch/).
2. **Monotonic Narrowing Only:** Every child token in a delegation chain **must** satisfy:
   - `child.ops ⊆ parent.ops` (no new operations can ever be added)
   - `child.budget <= parent.budget`
   - `child.expires_at <= parent.expires_at`
   Any attempt to widen scope or extend expiry fails chain verification mathematically.
3. **Zero Central Bottleneck:** Delegation happens completely offline inside browser WebAssembly (`@hyperii/client`) or local Rust services—zero extra roundtrip to an OAuth/OIDC server.

---

## 3. Hands-On Code Walkthrough

### Offline Attenuation in the Browser (`@hyperii/client`)

```ts

const parentClient = await HyperIIClient.create();
const subAgent = await HyperIIClient.create();

// Mint a strictly narrower child capability offline inside WebAssembly
const childTokenBytes = parentClient.attenuateCapabilityOffline({
  parentWireBytes: rootCapabilityWireBytes,
  newTokenId: crypto.getRandomValues(new Uint8Array(16)),
  subAgentHgeiBech32m: subAgent.hgei, // Bound strictly to subAgent's HgeiV3
  subsetOps: [10],                    // Allow ONLY op 10 (e.g. READ_POST)
  narrowerBudget: 5n,                 // Max 5 invocations
  narrowerExpirySeconds: 60n,         // Expires in 60 seconds
});
```

### Checking Capabilities on the Server (Rust)
- Ensure your server validates **both** the token's signature chain **and** that the active session's authenticated `HgeiV3` matches the leaf token's audience.
- Pair `HCapTokenV3` with the Layer 4 **512-byte `CCBF`** so any leaked or misbehaving child token can also be revoked globally in under a millisecond.

---

## 4. Common Pitfalls & Verification Checklist

- **Pitfall 1 — Passing a freshly rotated session's token over an old connection:** If a client creates a new `HyperIIClient` instance with a new random `identitySeed`, its `HgeiV3` changes! Re-issue or delegate the capability to the new session's `client.hgei`.
- **Pitfall 2 — Trying to delegate an operation not present in the parent token:** Even if the parent user is an admin in the database, offline attenuation checks the *parent wire token's* allowed ops list strictly.
- **Verification Test:** Present a valid `HCapTokenV3` over a second independent `HyperIIClient` session—confirm the server rejects it deterministically with [`HCAP_HOLDER_MISMATCH`](/05-errors/hcap-holder-mismatch/).

## Related Documentation
- Instant kill switch: [CCBF — 512-Byte Instant Revocation](/03-guides/ccbf-instant-revocation/)
- Error troubleshooting: [`HCAP_HOLDER_MISMATCH`](/05-errors/hcap-holder-mismatch/)
