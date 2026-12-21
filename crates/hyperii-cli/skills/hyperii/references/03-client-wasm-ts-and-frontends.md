# HyperII v3.0 — `@hyperii/client` (Browser WASM, Node.js & Frontends)

## 1. Verified `@hyperii/client` Public API Surface (`packages/client/src/index.ts`)

Install with `npm install @hyperii/client` (SLSA Build Level 3 attested; verify with `npm audit signatures`).

| Export | Kind | Verified Signature / Values |
| :--- | :--- | :--- |
| `initHyperII` | Async fn | `initHyperII(wasmSource?: BufferSource \| URL \| Response \| WebAssembly.Module): Promise<void>` |
| `HyperIIClient.create` | Static async | `HyperIIClient.create(options?: { identitySeed?: Uint8Array; dcid?: bigint; wasmSource?: ... }): Promise<HyperIIClient>` |
| `HyperIIClient.createDeterministic` | Static async | `createDeterministic(identitySeed, xwingSeed, dcid = 1n, wasmSource?): Promise<HyperIIClient>` (KATs & unit tests) |
| `client.hgei` | Getter | Bech32m self-certifying identity (`hgei1...`) |
| `client.isHandshakeComplete` | Getter | `boolean` — whether `X-Wing` handshake has completed |
| `client.handshakePublicKey()` | Method | Returns `1,216 B` `X-Wing` encapsulation public key (`Uint8Array`) |
| `client.transportPublicKey()` | Method | Returns `32 B` `TransportKeyCert` Ed25519 public key |
| `client.hcapPublicKey()` | Method | Returns `32 B` `HcapCapabilityToken` Ed25519 public key |
| `client.initiateHandshake(peerPk)` | Method | Client-side `X-Wing` encapsulation → returns `1,120 B` ciphertext |
| `client.completeHandshake(peerCt)` | Method | Server/peer-side `X-Wing` decapsulation installing directional `s2c`/`c2s` keys |
| `client.signHandshakePop(serverPk, ct)` | Method | Signs per-connection Proof-of-Possession transcript |
| `client.sealFrame(params)` | Method | `{ trafficClass, flipKey: bigint, fencingToken: bigint, opId: bigint, payload: Uint8Array } → Uint8Array` |
| `client.openFrame(wirePacket)` | Method | Authenticates AEAD, checks replay window & FLIP → returns plaintext `Uint8Array` |
| `client.lastReceivedOpId()` | Method | `bigint` — operation ID of last opened frame |
| `client.lastReceivedFlipStatus()` | Method | `FlipStatusValue` (`0=None`, `1=ExecuteFirstTime`, `2=CoalescedInFlight`, `3=ReplayedCached`) |
| `client.attenuateCapabilityOffline(p)` | Method | Offline monotonic child `HCapTokenV3` minting in WASM (`parentWireBytes`, `newTokenId`, `subAgentHgeiBech32m`, `subsetOps`, `narrowerBudget`, `narrowerExpirySeconds`) |
| `HyperIIClient.deriveHumanApproverPublicKey` | Static async | `(humanSecretKey32: Uint8Array) => Promise<Uint8Array>` |
| `HyperIIClient.computeHitlMsgId` | Static async | `(clientNonce16: Uint8Array, opId: number, targetResourceId: number) => Promise<Uint8Array>` |
| `HyperIIClient.signHumanEnclaveApproval` | Static async | `(humanSecretKey32, clientNonce16, opId, targetResourceId) => Promise<Uint8Array>` |
| `client.dispose()` | Method | Frees WASM linear memory (`this.session.free()`) |
| `TrafficClass` | Const enum | `Control: 0`, `RealtimeRpc: 1`, `Interactive: 2`, `Bulk: 3` |
| `FlipStatus` | Const enum | `None: 0`, `ExecuteFirstTime: 1`, `CoalescedInFlight: 2`, `ReplayedCached: 3` |

---

## 2. Standard Session Lifecycle (Browser & Node.js)

1. **Create once per session** (`await HyperIIClient.create(...)`) — `initHyperII()` is idempotent and handles both `fetch()` (browsers/Vite/Next/Edge) and `node:fs/promises` (`file:` URLs in Node.js 20+ / Vitest) with zero custom bundler WASM plugins required.
2. **Negotiate `X-Wing` + PoP:** Fetch server's `1,216 B` public key, call `initiateHandshake(serverPk)` and `signHandshakePop(serverPk, ct)`, send `{ ct, pop, transportPk, hgei }` to complete handshake.
3. **Seal & Open Frames:** Use `TrafficClass.Interactive` + `flipKey: 0n` for reads; use `TrafficClass.RealtimeRpc` + fresh 64-bit random `flipKey` + incrementing `fencingToken` for writes.
4. **Always `dispose()`:** Call `client.dispose()` on React `useEffect` cleanup, Vue `onUnmounted`, Svelte `$effect` cleanup, Angular `ngOnDestroy`, or Node process exit to release WASM linear memory.

See `assets/ts-client-bridge.ts` for a complete, production-ready single-boundary TypeScript adapter class.

---

## 3. Framework Integration & SSR Pitfalls

| Framework | Wiring Guidance | Common Pitfall & Fix |
| :--- | :--- | :--- |
| **React + Vite** | Instantiate adapter inside a singleton/context or `useEffect`, dispose on unmount. | **Pitfall:** React 18/19 StrictMode double-invokes `useEffect` in dev. Guard connection promises or dispose cleanly in the cleanup callback. |
| **React + Next.js (App Router)** | Put `@hyperii/client` calls strictly inside `"use client"` components or route handlers. | **Pitfall:** Calling `HyperIIClient.create()` during Server Component render without browser transport. Always gate browser session hooks behind `"use client"` + `useEffect`. |
| **Vue 3 + Vite** | Hold adapter in a composable (`useHyperII()`), clean up in `onUnmounted`. | **Pitfall:** Wrapping `HyperIIClient` inside Vue `reactive()` creates a Proxy that breaks WASM private fields. Use `shallowRef<HyperIIClient \| null>(null)`. |
| **Nuxt 3** | Initialize client sessions inside `onMounted` or a `.client.ts` plugin. | **Pitfall:** Running WebSocket/WASM session bootstrap in universal SSR setup. Keep transport inside `plugins/hyperii.client.ts` or `onMounted`. |
| **Angular (v17–v20)** | Provide `HyperIITransportService` (`providedIn: 'root'`), guard with `isPlatformBrowser`, implement `OnDestroy`. | **Pitfall:** Passing `--lang js` to Angular — Angular requires TypeScript (HyperII CLIs automatically enforce `--lang ts`). |
| **Svelte 5 + Vite** | Use Svelte 5 runes (`$state`, `$derived`, `$effect`) with cleanup return `() => transport.dispose()`. | **Pitfall:** Legacy Svelte 4 `$:` / `on:click` triggers compiler deprecation warnings in Svelte 5 templates. Always use `$state`, `$derived`, and `onclick`. |
| **Node.js 20+ CLI / Backend Worker** | Direct ESM import `import { HyperIIClient } from "@hyperii/client"`. `loadWasmBytes` auto-loads `.wasm` from disk via `file:` URL. | **Pitfall:** Custom edge sandboxes without `fetch` or `fs` access — pass preloaded bytes via `HyperIIClient.create({ wasmSource: wasmBytes })`. |
