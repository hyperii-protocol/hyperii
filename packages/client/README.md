# `@hyperii/client`

Official Browser WebAssembly (`hyperii-wasm`) and TypeScript SDK for **HyperII v3.0**.

Provides end-to-end hybrid post-quantum key exchange (`X-Wing`: ML-KEM-768 + X25519), RFC 8439 `ChaCha20-Poly1305` AEAD framing, 64-packet anti-replay windows, `FLIP` idempotency fencing, 4-tier `CPCP` priority scheduling, offline `HCapTokenV3` capability attenuation, and parameter-committed human enclave (`0x04`) signatures—compatible with Vite, Next.js, Webpack, browsers, and Node.js ESM with zero bundler hacks.

## Install

```bash
npm install @hyperii/client
```

## Quickstart

```ts
import { HyperIIClient, TrafficClass } from "@hyperii/client";

const client = await HyperIIClient.create();
const server = await HyperIIClient.create(); // replace with remote server public key

// 1. Hybrid Post-Quantum X-Wing Handshake
const ciphertext = client.initiateHandshake(server.handshakePublicKey());
server.completeHandshake(ciphertext);

// 2. Seal & Open an Encrypted HES-Aligned Frame with FLIP Idempotency
const wire = client.sealFrame({
  trafficClass: TrafficClass.Interactive,
  flipKey: 0x1001n,
  fencingToken: 1n,
  opId: 7n,
  payload: new TextEncoder().encode(JSON.stringify({ hello: "hyperii" })),
});

const plaintext = server.openFrame(wire);
console.log(new TextDecoder().decode(plaintext), client.hgei);
client.dispose();
server.dispose();
```

## License

Dual-licensed under **Apache-2.0** or **MIT** at your option.
