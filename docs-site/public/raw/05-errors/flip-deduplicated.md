---
source_url: "https://hyperii.pages.dev/05-errors/flip-deduplicated/"
markdown_url: "https://hyperii.pages.dev/raw/05-errors/flip-deduplicated.md"
title: "FLIP_DEDUPLICATED"
section: "Error Catalog"
version: "3.0.0"
description: "Layer 2 FLIP idempotency signal explaining how HyperII coalesces duplicate API retries, prevents double writes, and returns cached receipts cleanly."
---

**Layer:** Layer 2 — FLIP Fenced Lease-Idempotency  
**Severity:** Safe / Informational (Successful duplicate protection)  
**State Mutation:** **Exactly One** (duplicate retries coalesced cleanly)

## 1. What Happened (Plain English)

A client sent the exact same action more than once (for example, from a double-click or a mobile retry storm). HyperII recognized the duplicate automatically, committed the database change **once**, and safely coalesced the extra attempts.

## 2. Exact Wire / Runtime Trigger

A newly sealed frame arrived whose **FLIP lease nonce and 32-byte BLAKE3 content digest** matched an active in-flight lease (`FlipDecision::CoalesceInFlightLease`) or a recently completed lease inside the TTL window.

## 3. How to Fix (Client & Server)

- **Client (Normal Retries):** Treat `FLIP_DEDUPLICATED` as a safe idempotent outcome — do not alarm the user or generate a new nonce for the same logical submission.
- **Client (Bug Check):** Ensure your client generates a **new unique FLIP nonce** for each *distinct* user action. Reusing a nonce with a *different* BLAKE3 payload digest triggers a lease conflict rejection.
- **Server:** Ensure `FlipGatekeeper` lease TTLs cover your worst-case mobile retry window (e.g., `60_000 ms`).

## 4. How to Verify the Fix

- Send a `5×` concurrent burst with the same FLIP nonce and payload; verify `1` database row is committed and `4` requests resolve with `FLIP_DEDUPLICATED`.
- Send two distinct mutations with unique nonces and confirm both execute with `FlipDecision::ExecuteFirstTime`.
