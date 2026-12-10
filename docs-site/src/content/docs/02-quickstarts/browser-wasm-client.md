---
title: Browser WASM & TypeScript Client Quickstart
description: Install @hyperii/client to run post-quantum X-Wing handshakes, ChaCha20-Poly1305 AEAD, offline capability delegation, and HITL signing inside the browser.
---

:::note[Plain-English Summary]
**What you'll build:** Install `@hyperii/client` (`3.0.0` GA), load its built-in WebAssembly cryptographic driver, and complete a quantum-safe handshake plus encrypted message roundtrip right inside your browser or Node.js app.
:::

**`@hyperii/client`** ships the compiled Rust WebAssembly cryptographic driver (`hyperii_wasm_bg.wasm`) wrapped in an ergonomic ESM TypeScript SDK that works out-of-the-box in **Vite, Next.js, Webpack, and Node.js 20+** with zero custom bundler plugins.

## 1. Install `@hyperii/client`

```bash
npm install @hyperii/client
```

## 2. Initialize WASM & Establish a Post-Quantum Session

```ts
import { initHyperII, TrafficClass } from '@hyperii/client';

// 1. Load the embedded WASM cryptographic engine once at app startup
const { HyperIIClient, computeHitlCommitDigest, signHitlApproval } =
  await initHyperII();

// 2. Construct an authenticated browser client session
const client = new HyperIIClient('web.example.internal');

// 3. Perform hybrid X-Wing (ML-KEM-768 + X25519) key exchange
const clientHello = client.createClientHello();
// -> Transmit `clientHello` bytes to your HyperII server endpoint
// <- Receive `serverHello` bytes from the server
client.completeHandshake(serverHello);

// 4. Seal an interactive mutation (P1 lane) with ChaCha20-Poly1305 AEAD
const sealedFrame = client.sealFrame(
  TrafficClass.Interactive,
  new TextEncoder().encode(JSON.stringify({ op: 'POST_CREATE', title: 'Hello HyperII' })),
);

// 5. Open an encrypted response frame (rejects any 1-bit tamper or replay)
const plaintextBytes = client.openFrame(serverResponseFrame);
```

## 3. Sign a Parameter-Committed Human Enclave Approval (`0x04`)

When an AI agent proposes a destructive action (such as archiving or deleting a resource), the browser computes a deterministic BLAKE3 digest committing to the exact operation, target resource ID, nonce, and expiry, and signs it with the approver's Ed25519 key:

```ts
const digest = computeHitlCommitDigest(
  'DELETE_POST',
  'post-42',
  nonce16Bytes,
  BigInt(Date.now() + 60_000),
);
const approvalSignature = signHitlApproval(approverSecretKey32, digest);
```

If an attacker intercepts the request and alters `post-42` to `post-99`, the server's Layer 5 enclave guard rejects the request immediately with **`0x04`**.

## Bundler Compatibility

`@hyperii/client` automatically resolves its `.wasm` binary via `new URL('../wasm/hyperii_wasm_bg.wasm', import.meta.url)` in browsers and `node:fs/promises` in Node ESM / Vitest, requiring zero `vite-plugin-wasm` configuration.

### Expected Runtime Verification

After calling `initHyperII()` and `completeHandshake(serverHello)`, `client.sealFrame(...)` returns a binary `Uint8Array` with `32 B` overhead (`16 B` header + `16 B` Poly1305 tag), and `client.openFrame(...)` returns the exact UTF-8 response bytes.

:::tip[Troubleshooting Common Issues]
- **`AEAD_TAG_FAIL` on first response:** Confirm both client and server completed `completeHandshake(...)` on the same session and no HTTP proxy altered the raw binary WebSocket/HTTP body.
- **`0x04` Human Enclave rejected:** Ensure the exact `op`, `targetId`, `nonce`, and `expiresAtMs` passed to `computeHitlCommitDigest(...)` match the payload submitted to the server byte-for-byte.
:::
