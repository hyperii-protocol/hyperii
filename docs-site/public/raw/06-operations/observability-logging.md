---
source_url: "https://hyperii.pages.dev/06-operations/observability-logging/"
markdown_url: "https://hyperii.pages.dev/raw/06-operations/observability-logging.md"
title: "Observability & Structured Logging"
section: "Operations & Governance"
version: "3.0.0"
description: "Monitor HyperII v3.0 in production using OpenTelemetry, Prometheus counters, privacy-preserving HMAC trace forking, and safe zero-secret structured logs."
---

> **Plain-English Summary**
**See everything without leaking secrets:** HyperII exposes clean counters for every security layer (tamper drops, replay drops, FLIP deduplications, CCBF revocations, and AI `0x04`/`0x05` blocks) so your Grafana or Prometheus dashboards spot attacks immediately—while strictly forbidding raw private keys, capability tokens, or plaintext payloads from ever appearing in logs.

## 1. Core Telemetry Counters to Watch in Production

Every layer of the HyperII Five-Layer Defense Model emits explicit operational signals you can wire directly into **Prometheus**, **OpenTelemetry (OTLP)**, and **Grafana**:

| Layer | Metric / Signal | Healthy Baseline | Alert Trigger & Meaning |
| :---: | :--- | :--- | :--- |
| **Layer 1** | `aead_tag_fail_total` | `0` | Any sudden spike indicates wire corruption, proxy misconfiguration (`gzip on`), or active packet tampering |
| **Layer 2** | `replay_dropped_total` | `0` (rare UDP dupes) | Sustained burst indicates packet replay attack or broken client reconnect state |
| **Layer 2** | `flip_deduplicated_total` | Low / proportional to mobile retries | High rate confirms FLIP is actively preventing double writes during client retry storms |
| **Layer 4** | `hcap_holder_mismatch_total` | `0` | **High-severity security alert:** a stolen `HCapTokenV3` is being replayed from another device/session |
| **Layer 4** | `hcap_revoked_ccbf_total` | Low (post-logout) | Confirms 512 B `CCBF` kill switch is blocking revoked tokens cleanly |
| **Layer 5** | `ai_taint_blocked_0x05_total` | `0` (or expected red-team tests) | Untrusted external input attempted to reach a privileged sink without sanitization |
| **Layer 5** | `hitl_enclave_rejected_0x04_total` | `0` | Missing, expired, agent-forged, or TOCTOU-tampered human approval blocked |

---

## 2. Privacy-Preserving Distributed Tracing (`HMAC Trace Forking`)

### Why Standard Trace IDs Leak Correlation Across Trust Boundaries
Standard W3C `traceparent` headers pass the same global `trace_id` verbatim across organizations, letting external partners correlate internal call graphs.

### How HyperII Solves It (`TV-4`)
HyperII derives cross-domain child trace IDs via **keyed BLAKE3 trace forking** (verified by Golden Vector `TV-4`). Internal engineers with the organization's tracing key can reconstruct the full end-to-end call graph, while external peers see unlinkable 16-byte trace IDs.

---

## 3. Zero-Secret Structured Logging Rules

When emitting structured JSON logs from your HyperII handlers:

### Always Log (Safe Metadata)
- `op_id`, `traffic_class` (`P0`..`P3`), `latency_us`, `flip_status`, `error_category` (`0x04`, `0x05`, `AEAD_TAG_FAIL`), and short anonymized `hgei_prefix` (first 12 chars of `hgei1...`).

### NEVER Log (Strictly Prohibited)
- Raw `X-Wing` private keys, Ed25519 signing keys, or derived `c2s`/`s2c` AEAD session keys.
- Full serialized `HCapTokenV3` capability wire bytes.
- Unsanitized `Tainted<T>` external user prompts containing PII or credentials.

---

## 4. Recommended Observability Stack

HyperII integrates seamlessly with any OpenTelemetry-compatible backend:
- **Metrics:** Prometheus scraping `/metrics` or OTLP push (`:4317` / `:4318`)
- **Dashboards:** Grafana LGTM (`Loki` logs + `Grafana` dashboards + `Tempo` traces + `Mimir`/Prometheus metrics)
- **Container Resource Tracking:** Monitor container CPU throttling and steady-state RSS memory (HyperII targets `< 10 MiB` baseline RSS inside a `1.0 vCPU / 512 MiB` cap)

## Related Documentation
- Pre-deployment checklist: [Production Runbook](/06-operations/production-runbook/)
- Error code catalog: [Error Reference Explorer](/05-errors/)
