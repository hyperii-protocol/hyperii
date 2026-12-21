---
source_url: "https://hyperii.pages.dev/07-agents/recipe-migrate-rest/"
markdown_url: "https://hyperii.pages.dev/raw/07-agents/recipe-migrate-rest.md"
title: "Recipe: Migrate a Legacy REST Endpoint"
section: "AI Agent Recipes"
version: "3.1.0"
description: "Step-by-step recipe for migrating an existing REST/JSON endpoint to HyperII v3.0 behind a single transport boundary without breaking UI components or PostgreSQL schemas."
---

Use this recipe to migrate an existing HTTP/REST + JWT endpoint to HyperII v3.0 incrementally.

## Step 1 — Inventory Endpoint Contract & Database Side Effects

Document the endpoint's:
- Request fields, response fields, and PostgreSQL tables (including any `JSONB` columns like `metadata_jsonb`)
- Whether it mutates state (requires Layer 2 **FLIP** lease fencing)
- Required authorization role (maps to a Layer 4 **`HCapTokenV3`** capability)
- Whether AI or destructive execution is involved (requires Layer 5 **`0x05`** / **`0x04`**)

## Step 2 — Extract Frontend Transport Interface

Move all `fetch(...)` and `WebSocket` calls for the endpoint out of React/Vue components into a single typed `Transport` interface. Keep component props and return types 100% identical.

## Step 3 — Implement the HyperII Binary Operation

1. Assign a unique opcode and CPCP lane (`P1` for interactive writes, `P2` for reads, `P3` for bulk streams).
2. Implement the Rust handler reusing the exact same PostgreSQL schema and `JSONB` columns.
3. Wire the `@hyperii/client` WASM driver inside the new `Transport` implementation using `client.sealFrame(...)` and `client.openFrame(...)`.

## Step 4 — Parity & Security Verification

- Confirm UI behavior and database rows are byte-for-byte consistent between Legacy and HyperII.
- Confirm plaintext JSON is no longer visible in proxy inspection (Layer 1 X-Wing + AEAD).
- Confirm `5×` concurrent mutation retries produce exactly `1` PostgreSQL row (Layer 2 FLIP).
- Confirm stolen token replay from another session fails with `HCAP_HOLDER_MISMATCH` (Layer 4).
