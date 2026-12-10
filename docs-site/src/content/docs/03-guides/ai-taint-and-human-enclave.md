---
title: AI Taint Barrier (0x05) & Human Enclave (0x04)
description: Defeat indirect prompt injection and TOCTOU parameter-swapping attacks with protocol-level taint tracking and cryptographic Human-in-the-Loop commitments.
---

:::note[Plain-English Summary]
AI assistants read untrusted external text every day. HyperII builds a quarantine wall directly into the wire contract so untrusted text can never silently trigger privileged database actions (`0x05`), and high-risk actions always require a human sign-off locked mathematically to the exact target ID (`0x04`).
:::

AI-integrated applications face two structural vulnerabilities that regex filters and LLM guardrails cannot eliminate:

<pre class="h2-flow-box" aria-label="Layer 5 Taint Quarantine and Parameter-Committed Human Enclave Flow">
External Untrusted Text ──► Deserialized as Tainted&lt;T&gt;
                                 │
                                 ├── Direct to privileged sink (no sanitizer) ──► REJECT 0x05 (zero DB writes)
                                 │
                                 └── Approved Sanitizer Policy ──► Promoted Proposal
                                                                         │
                                                                         ▼ Human signs BLAKE3(action || target_id || nonce || exp)
                                                                   Server recomputes digest from actual execution params
                                                                         ├── target_id intact &amp; sig valid (40.42 µs) ──► COMMIT
                                                                         └── target_id swapped / expired / missing   ──► REJECT 0x04
</pre>

1. **Zero-Keyword Indirect Prompt Injection:** Benign-looking external text tricks an AI agent into invoking a privileged database or tool sink.
2. **TOCTOU (Time-of-Check to Time-of-Use) Approval Swapping:** A human approves an AI proposal for safe item `#1`, and a compromised middleware swaps the target parameter to critical item `#99` right before execution.

HyperII **Layer 5** solves both deterministically at the protocol boundary.

## 1. Wire-Level Taint Provenance (`0x05`)

Any field marked `tainted<T>` in an HCS v3 contract is deserialized into `Tainted<T>`.

- **Zero Keyword Guessing:** Even completely benign text (such as `"Please review editorial note"`) remains cryptographically tainted if it originated from an untrusted source.
- **Explicit Sanitizer Promotion:** A `Tainted<T>` value **cannot** be unwrapped into a privileged sink unless it passes through an authorized sanitizer policy registered for that contract operation.
- **Fail-Closed Rejection:** Attempting to execute a privileged sink with an unsanitized `Tainted<T>` payload (e.g., policy `none`) aborts immediately with error code **`0x05`**.

## 2. Parameter-Committed Human Enclave (`0x04`)

Operations flagged `human_enclave = REQUIRED` demand a cryptographic **Human-in-the-Loop (HITL)** Ed25519 approval signature over a canonical **BLAKE3 commitment**:

- **Committed Fields:** `domain_separator || action_name || target_resource_id || nonce(16B) || expires_at_ms`
- **Verification Latency:** **`40.42 µs/op`**
- **TOCTOU Immunity:** If an attacker intercepts a valid human signature generated for `target_id = 1` and rewrites the request body to `target_id = 99`, the server recomputes the commitment digest from the *actual* execution parameters, detects the Ed25519 mismatch, and blocks the mutation with **`0x04`** — zero database rows modified.

## Verification Checklist

- Confirm untrusted external fields are wrapped in `Tainted<T>` at deserialization.
- Never bypass `into_trusted_sink` with raw string extraction.
- Always commit the exact target resource identifier, action, nonce, and short expiry inside the HITL digest.
- See [Recipe: Wire a Human Enclave Gate](/07-agents/recipe-wire-human-enclave/) for an AI-agent implementation guide.
