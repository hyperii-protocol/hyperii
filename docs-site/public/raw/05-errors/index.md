---
source_url: "https://hyperii.pages.dev/05-errors/"
markdown_url: "https://hyperii.pages.dev/raw/05-errors/index.md"
title: "Error Reference Explorer"
section: "Error Catalog"
version: "3.0.0"
description: "Interactive catalog and complete normative index of HyperII v3.0 deterministic protocol error signals across Layers 1 through 5."
---

HyperII emits **deterministic, structured security and protocol error signals** mapped directly to the five defense layers. Every rejection is fail-closed and guarantees **zero partial state mutation**.

See individual error documentation pages under https://hyperii.pages.dev/05-errors/ or consult https://hyperii.pages.dev/ai-manifest.json (errorCodeIndex).

## Complete Summary Table

| Error Signal | Layer | Category | Immediate Meaning |
| :--- | :---: | :--- | :--- |
| [`AEAD_TAG_FAIL`](/05-errors/aead-tag-fail/) | Layer 1 | Wire Confidentiality & Integrity | `ChaCha20-Poly1305` authentication tag mismatch (tampered bit or wrong session key) |
| [`REPLAY_DROPPED`](/05-errors/replay-dropped/) | Layer 2 | Wire Anti-Replay | Duplicate or stale packet sequence number outside 64-packet sliding window |
| [`FLIP_DEDUPLICATED`](/05-errors/flip-deduplicated/) | Layer 2 | Idempotency Fencing | Duplicate concurrent mutation coalesced into active BLAKE3 FLIP lease |
| [`HCAP_HOLDER_MISMATCH`](/05-errors/hcap-holder-mismatch/) | Layer 4 | Holder-of-Key Authorization | Presented `HCapTokenV3` `audience_hgei` does not match active session identity |
| [`HCAP_REVOKED_CCBF`](/05-errors/hcap-revoked-ccbf/) | Layer 4 | Instant Revocation | Capability (or an ancestor in its chain) matched the `512 B` CCBF revocation filter |
| [`0x04`](/05-errors/0x04-human-enclave/) | Layer 5 | Human Enclave (HITL) | Missing, expired, or parameter-mismatched (TOCTOU) Ed25519 human approval |
| [`0x05`](/05-errors/0x05-ai-taint/) | Layer 5 | AI Taint Provenance | Unsanitized `Tainted<T>` payload attempted to reach a privileged execution sink |

Select any error code card or table link above for root-cause analysis, attacker vs. legitimate-bug diagnosis, and exact remediation steps.
