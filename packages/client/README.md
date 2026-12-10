# `@hyperii/client`

[![npm](https://img.shields.io/npm/v/@hyperii/client?style=flat-square&logo=npm)](https://www.npmjs.com/package/@hyperii/client)
[![SLSA Level 3](https://img.shields.io/badge/SLSA-Level%203%20Provenance-1f6feb?style=flat-square)](https://registry.npmjs.org/-/npm/v1/attestations/@hyperii%2fclient@3.0.0)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue?style=flat-square)](https://github.com/hyperii-protocol/hyperii/blob/main/LICENSE-APACHE)
[![Docs](https://img.shields.io/badge/docs-hyperii.pages.dev-0f172a?style=flat-square)](https://hyperii.pages.dev/)

Official Browser WebAssembly (`hyperii-wasm`) and TypeScript SDK for **HyperII v3.0**.

Delivers hybrid post-quantum key exchange (**X-Wing**: `ML-KEM-768` + `X25519`), RFC 8439 **`ChaCha20-Poly1305`** AEAD framing (`32 B` overhead), 64-packet anti-replay windows, **BLAKE3 FLIP** idempotency fencing, 4-tier **CPCP** priority scheduling, offline **`HCapTokenV3`** capability attenuation, **`512 B` CCBF** revocation checks, and parameter-committed Ed25519 Human Enclave (`0x04`) signatures—compatible with Vite, Next.js, Webpack, browsers, and Node.js 20+ ESM with zero custom bundler plugins.

## Installation

```bash
npm install @hyperii/client
```

## Opt-In Universal Starter Template (`npx`)

Scaffold a commented, production-structured project without modifying existing files unless `--force` is passed (supports `--dry-run`):

```bash
# Full-stack Rust server + Browser WASM/TS adapter + .hcs contract
npx @hyperii/client init my-app --preset web-app

# Available presets: web-app | api-service | tool-cli | ai-agent
npx hyperii-init my-agent --preset ai-agent
```

## TypeScript & WASM Quickstart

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

## Deterministic Protocol Error Codes

| Code / Signal | Layer | Meaning |
| :--- | :---: | :--- |
| `AEAD_TAG_FAIL` | L1 | Ciphertext or header authentication tag verification failed |
| `REPLAY_DROPPED` | L2 | Frame packet number fell outside or duplicated the 64-packet anti-replay window |
| `FLIP_DEDUPLICATED` | L2 | Concurrent retry coalesced cleanly onto an active BLAKE3 FLIP lease |
| `HCAP_HOLDER_MISMATCH` | L4 | Capability token presented by a session whose `HgeiV3` does not match holder binding |
| `HCAP_REVOKED_CCBF` | L4 | Capability token revoked globally in the `512 B` Cascading Bloom Filter |
| `0x05` | L5 | Unsanitized `Tainted<T>` data attempted to reach a privileged contract sink |
| `0x04` | L5 | Missing, expired, or parameter-mismatched Ed25519 Human Enclave (HITL) approval |

Full error troubleshooting runbooks: [`https://hyperii.pages.dev/05-errors/`](https://hyperii.pages.dev/05-errors/).

## Verify SLSA Build Level 3 Provenance

`@hyperii/client` is published exclusively via GitHub Actions OIDC Trusted Publishing with cryptographic Sigstore / SLSA v1 attestations:

```bash
npm audit signatures
npm view @hyperii/client@3.0.0 dist.attestations --json
```

## Documentation & License

- **Docs Portal:** [`https://hyperii.pages.dev/`](https://hyperii.pages.dev/)
- **AI Agent Index:** [`https://hyperii.pages.dev/llms.txt`](https://hyperii.pages.dev/llms.txt)
- **Repository:** [`https://github.com/hyperii-protocol/hyperii`](https://github.com/hyperii-protocol/hyperii)
- **License:** Dual-licensed under **Apache-2.0** or **MIT**, at your option.
