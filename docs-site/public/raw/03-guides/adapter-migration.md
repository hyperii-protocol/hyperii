---
source_url: "https://hyperii.pages.dev/03-guides/adapter-migration/"
markdown_url: "https://hyperii.pages.dev/raw/03-guides/adapter-migration.md"
title: "Incremental Adapter Migration"
section: "Engineering Guides"
version: "3.1.0"
description: "Migrate an existing REST/JSON web application to HyperII v3.0 gradually via a single transport adapter boundary without rewriting your UI or database."
---

> **Plain-English Summary**
**You do NOT need a risky "big-bang rewrite" to adopt HyperII.** Keep your existing React/Next.js/Vue frontend components and your existing PostgreSQL/SQL/MongoDB database 100% untouched. Replace only the single thin network client file (`apiClient.ts`) and migrate one sensitive endpoint at a time.

## 1. The Single-Boundary Adapter Pattern

### Why Big-Bang Rewrites Fail
Teams often hesitate to upgrade API security because they assume it requires rewriting every UI screen, state store, and database table at once. HyperII is designed specifically to sit behind **one clean adapter interface**:

```text
Existing UI Components (React / Next.js / Vue / Svelte — ZERO UI Changes)
        │
        ▼
Single Transport Adapter (src/services/apiClient.ts)
   ├─ Feature flag OFF ──▶ Existing fetch('/api/...') REST endpoint
   └─ Feature flag ON  ──▶ @hyperii/client (X-Wing + AEAD + FLIP + HCapTokenV3)
                                  │
                                  ▼
                         HyperII Rust Gateway ──▶ Existing PostgreSQL / SQL Database (ZERO Schema Changes)
```

---

## 2. Step-by-Step Migration Playbook

### Step 1 — Isolate Your Current HTTP Calls
If your UI components call `fetch()` directly inside buttons or hooks, centralize them behind a typed service module (for example `src/services/apiClient.ts`) exporting clean domain methods:
- `listItems()`
- `createItem(payload)`
- `deleteItem(id, humanApproval)`

### Step 2 — Define Your `.hcs` Service Contract
Map each domain method to an explicit binary operation ID (`opId`) and safety tier inside `contracts/app.hcs`:
- Read queries → `P1` / `P2` lane, `flipKey = 0n`
- Create / Update mutations → `P2` lane + Layer 2 **`FLIP`** `flipKey`
- Destructive / AI-triggered actions → Layer 5 **`Tainted<T>` (`0x05`)** + **Human Enclave (`0x04`)**
- Large exports / downloads → `P3` bulk streaming lane

### Step 3 — Swap the Adapter Implementation Behind a Flag
Install `@hyperii/client` in your frontend and route high-value operations through `HyperIIClient` while legacy read-only endpoints continue working side-by-side:

```ts

let session: HyperIIClient | null = null;

async function getHyperIISession(): Promise<HyperIIClient> {
  if (!session) {
    session = await HyperIIClient.create({ dcid: BigInt(Date.now()) });
    // Complete X-Wing handshake with your HyperII gateway endpoint
  }
  return session;
}

export async function createOrder(orderPayload: unknown, flipKey: bigint) {
  const client = await getHyperIISession();
  const frame = client.sealFrame({
    trafficClass: TrafficClass.Interactive,
    flipKey,
    fencingToken: 1n,
    opId: 10n,
    payload: new TextEncoder().encode(JSON.stringify(orderPayload)),
  });
  // Transmit raw binary `frame` over WebSocket/HTTPS binary endpoint & open response
  return frame;
}
```

### Step 4 — Keep Your Existing Database Schema Untouched
HyperII gateways read and write directly to your existing PostgreSQL, MySQL, or SQLite tables (including native `JSONB` columns). You only optionally store `fencing_token` or audit columns where your compliance team wants durable history.

### Step 5 — Validate Parity & Cut Over Traffic
1. Run your existing end-to-end UI tests (Playwright/Cypress) against the HyperII adapter—every user flow should behave identically on screen.
2. Verify security upgrades live: confirm 1-bit tamper drops (`AEAD_TAG_FAIL`), 5× retries coalesce (`FLIP_DEDUPLICATED`), and stolen tokens fail (`HCAP_HOLDER_MISMATCH`).
3. Shift traffic incrementally (10% → 50% → 100%) and retire the legacy REST handler once telemetry confirms zero errors.

---

## 3. Recommended Migration Order (Lowest Risk First)

1. **First:** Authentication, session revocation (`CCBF`), and write/payment endpoints (`FLIP`) — highest immediate security ROI.
2. **Second:** AI assistant / tool-calling endpoints (`0x05` taint + `0x04` human enclave).
3. **Third:** Heavy bulk exports (`P3` lane) to immediately cut server memory consumption.
4. **Last:** Remaining read-only catalog endpoints.

## Related Documentation
- Start fresh with the template: [Universal Starter Template & Scaffolder](/02-quickstarts/starter-template/)
- AI coding agent playbook: [Recipe: Migrate a Legacy REST Endpoint](/07-agents/recipe-migrate-rest/)
- Reverse proxy setup: [Nginx & TLS Hardening](/03-guides/nginx-tls-hardening/)
