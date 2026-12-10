---
title: Incremental Adapter Migration
description: Migrate an existing REST/WebSocket web application to HyperII v3.0 without rewriting UI components or database schemas.
---

:::note[Plain-English Summary]
You do not have to throw away your existing React frontend or PostgreSQL schema to adopt HyperII. By routing network calls through one thin adapter interface, you can migrate endpoints incrementally with instant feature-flag rollback.
:::

Adopting HyperII v3.0 does **not** require rewriting your React/Vue frontend or migrating away from PostgreSQL. HyperII's controlled reference architecture (**StandardDispatch**) proves that an entire production web application can move from REST + plain WebSockets to full post-quantum HyperII by swapping **one transport abstraction boundary**.

## The Single-Boundary Adapter Pattern

1. **Isolate Network Calls Behind a Transport Interface:**
   Keep all React components, hooks, forms, and state management strictly agnostic to HTTP or WebSockets. Route every read, write, triage, and export call through a single TypeScript interface (for example, `AppTransport`).
2. **Swap the Transport Driver:**
   Replace the legacy `fetch` / `WebSocket` implementation with a `@hyperii/client` WASM driver that runs the X-Wing handshake on boot and seals all operations into encrypted binary frames.
3. **Reuse Your Existing PostgreSQL Schema & `JSONB`:**
   HyperII's Rust backend connects directly to your existing PostgreSQL database (`users`, `posts`, `bookmarks`, `metadata_jsonb`). Custom attributes added dynamically by end users persist cleanly in `JSONB` with zero schema migrations.

## Zero-Disruption Rollout Strategy

| Phase | Traffic Path | Rollback Cost |
| :--- | :--- | :--- |
| **Phase 1 — Shadow Dual-Stack** | Run HyperII backend alongside legacy REST on a separate port against the same PostgreSQL schema | Instant (zero user impact) |
| **Phase 2 — Canary Browser Flag** | Toggle the `AppTransport` driver to `@hyperii/client` for internal & canary cohorts | Instant feature-flag toggle |
| **Phase 3 — Full Cutover** | Route 100% of authenticated first-party traffic over HyperII; retire legacy bearer endpoints | Keep read-only public REST if needed |

See [Recipe: Migrate a Legacy REST Endpoint](/07-agents/recipe-migrate-rest/) for a step-by-step checklist.
