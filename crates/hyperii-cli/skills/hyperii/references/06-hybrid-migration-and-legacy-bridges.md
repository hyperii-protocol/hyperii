# HyperII v3.0 — Hybrid Migration & Legacy Bridges (REST, Express, Spring Boot, Next.js)

Most production teams adopt HyperII **incrementally** without rewriting working read APIs or static web stacks.

---

## 1. Three Proven Rollout Patterns

### Pattern A — Sidecar / Dual-Endpoint Hybrid (Recommended First Step)
- Keep existing public `GET` endpoints on REST/CDN (Express, Spring Boot, Django, Next.js Route Handlers).
- Route sensitive mutations (`POST/PUT/DELETE` payments, ledger transfers, session revocations) and AI tool executions to a Rust HyperII service (`:4000`) through a single `HyperIIAppTransport` adapter in the frontend (`assets/ts-client-bridge.ts`).
- Both backends can share the same PostgreSQL / MySQL / MongoDB database while HyperII enforces `FLIP` idempotency, `HCapTokenV3`, and Layer 5 `0x05`/`0x04` guards on all high-trust writes.

### Pattern B — `hyperii-bridge` Gateway Proxy (Zero Client Rewrite Initially)
Enable the `server` feature on `hyperii` (`hyperii = { version = "3.1.0", features = ["server", "ai-safety"] }`) to use `hyperii::bridge`:
- `HyperIIGatewayEngine` tracks atomic request, taint-block, FLIP epoch, HES bytes, and order commit metrics.
- `LegacyProtocol` maps `RestOpenApi`, `GraphQl`, `Grpc`, `SoapXml`, `WebSocket`, and `Webhook` traffic into HyperII wire semantics.
- `handle_http_gateway_request(&raw_http)` and `handle_websocket_stream_connection(&mut stream, &req_str)` bridge legacy HTTP/WebSocket callers safely while tagging untrusted MCP/webhook payloads as `Tainted<T>`.

### Pattern C — Polyglot FFI Integration (Spring Boot / Java, Python, Go, C/C++)
- Use `crates/hyperii-ffi` (C ABI) when embedding HyperII primitives directly inside JVM (JNI/Panama), Python (`ctypes`), or Go (`cgo`) services, OR keep a co-located Rust `hyperii` sidecar container communicating over loopback/UDS so JVM/Python services remain 100% memory-safe without native JNI maintenance.

---

## 2. Step-by-Step Endpoint Migration Playbook (REST → HyperII)

1. **Pick 1 High-Risk Mutation First:** e.g. `POST /api/v1/transfers` or `POST /api/v1/ai/execute-tool`.
2. **Declare the `.hcs` Operation:** Add `op create_transfer(op_id = 10)` with `lane = P1_REALTIME_RPC`, `idempotency = FLIP_FENCED`, `capability = "transfers:write"` in `contracts/app.hcs`.
3. **Wrap the Existing Domain Service:** Keep your existing SQL transaction logic; place `HCapTokenV3::verify_authenticated_invocation` and `FlipGatekeeper::check_and_fence` directly in front of it.
4. **Swap Only the Frontend Transport Call:** Replace `fetch('/api/v1/transfers', ...)` with `transport.sealCreateRecord(...)` inside your single `hyperiiAdapter.ts` boundary (UI components stay untouched!).
5. **Run Dual-Stack Shadow / Parity Verification:** Confirm identical DB rows under single requests, and verify that 5× concurrent retries coalesce into **1** DB commit on HyperII instead of duplicate rows.
6. **Decommission Legacy Mutating Route:** Once telemetry confirms zero fallback traffic, remove the legacy unprotected REST mutation endpoint.

---

## 3. Common Migration Pitfalls

- **Pitfall: Copying JWT bearer logic into HyperII.** Never pass raw bearer JWT strings inside HyperII payloads as the sole auth mechanism; mint holder-of-key `HCapTokenV3` tokens bound to the client's `HgeiV3` session keypair.
- **Pitfall: Forgetting `FLIP` keys on retried UI buttons.** Generate a stable `flipKey: bigint` per logical user action (e.g., on form submit start) and reuse that exact `flipKey` across network retries — generating a brand-new random `flipKey` on every retry defeats FLIP deduplication!
