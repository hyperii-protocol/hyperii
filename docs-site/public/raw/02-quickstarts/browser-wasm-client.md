---
source_url: "https://hyperii.pages.dev/02-quickstarts/browser-wasm-client/"
markdown_url: "https://hyperii.pages.dev/raw/02-quickstarts/browser-wasm-client.md"
title: "Browser WASM & TypeScript Client Quickstart"
section: "Installation & Quickstarts"
version: "3.0.0"
description: "Install @hyperii/client to run post-quantum X-Wing handshakes, ChaCha20-Poly1305 AEAD, offline capability delegation, and HITL signing inside the browser."
---

> **Plain-English Summary**
**What you'll build:** Install `@hyperii/client` (`3.0.0` GA), load its built-in WebAssembly cryptographic driver, and complete a quantum-safe handshake plus encrypted message roundtrip right inside your browser or Node.js app.

*See all installation options (including the Windows Smart Installer `.exe` with 6 frontend frameworks) in the [Installation Guide](/02-quickstarts/installation/), or install Node.js (`>= 20`) from scratch in [Complete Environment Setup](/02-quickstarts/environment-setup/).*

**`@hyperii/client`** ships the compiled Rust WebAssembly cryptographic driver (`hyperii_wasm_bg.wasm`) wrapped in an ergonomic ESM TypeScript SDK that works out-of-the-box in **Vite, Next.js, Webpack, and Node.js 20+** with zero custom bundler plugins.

## 1. Install `@hyperii/client`

```bash
npm install @hyperii/client
```

## 2. Initialize WASM & Establish a Post-Quantum Session

```ts

// 1. Construct an authenticated browser client session (loads WASM automatically)
const client = await HyperIIClient.create({ dcid: 777n });

// 2. Perform hybrid X-Wing (ML-KEM-768 + X25519) key exchange
// -> Receive the server's 1,216-byte X-Wing encapsulation key
const clientCiphertext = client.initiateHandshake(serverEncapsulationKey);
// -> Transmit `clientCiphertext` (1,120 bytes) to your HyperII server endpoint
//    (or call `server.completeHandshake(clientCiphertext)` on the peer)

// 3. Seal an interactive mutation (P2 lane) with FLIP + ChaCha20-Poly1305 AEAD
const sealedFrame = client.sealFrame({
  trafficClass: TrafficClass.Interactive,
  flipKey: 1001n,
  fencingToken: 1n,
  opId: 10n,
  payload: new TextEncoder().encode(JSON.stringify({ op: 'POST_CREATE', title: 'Hello HyperII' })),
});

// 4. Open an encrypted response frame (rejects any 1-bit tamper or replay)
const plaintextBytes = client.openFrame(serverResponseFrame);
const flipOutcome = client.lastReceivedFlipStatus(); // e.g. FlipStatus.ExecuteFirstTime

// 5. Release WASM linear memory when finished
client.dispose();
```

## 3. Sign a Parameter-Committed Human Enclave Approval (`0x04`)

When an AI agent proposes a destructive action (such as archiving or deleting a resource), the browser computes a deterministic 16-byte BLAKE3 message digest committing to the exact nonce, operation ID, and target resource ID, and signs it with the approver's Ed25519 key:

```ts
const msgId = await HyperIIClient.computeHitlMsgId(
  nonce16Bytes,
  42, // opId (e.g. DELETE_POST)
  99, // targetResourceId
);
const approvalSignature = await HyperIIClient.signHumanEnclaveApproval(
  approverSecretKey32,
  nonce16Bytes,
  42,
  99,
);
```

If an attacker intercepts the request and alters target resource `99` to `100`, the server's Layer 5 enclave guard rejects the request immediately with **`0x04`**.

## Bundler Compatibility

`@hyperii/client` automatically resolves its `.wasm` binary via `new URL('../wasm/hyperii_wasm_bg.wasm', import.meta.url)` in browsers and `node:fs/promises` in Node ESM / Vitest, requiring zero `vite-plugin-wasm` configuration.

### Expected Runtime Verification

After `HyperIIClient.create(...)` and `initiateHandshake(...)` / `completeHandshake(...)`, `client.sealFrame(...)` returns a binary `Uint8Array` with `32 B` overhead (`16 B` header + `16 B` Poly1305 tag), and `client.openFrame(...)` returns the exact UTF-8 response bytes.

> **Troubleshooting Common Issues**
- **`AEAD_TAG_FAIL` on first response:** Confirm both peers completed the X-Wing handshake on the same session and no HTTP proxy altered the raw binary WebSocket/HTTP body.
- **`0x04` Human Enclave rejected:** Ensure the exact `nonce16Bytes`, `opId`, and `targetResourceId` passed to `HyperIIClient.signHumanEnclaveApproval(...)` match the payload submitted to the server byte-for-byte.
