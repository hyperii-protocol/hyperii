---
title: Observability & Structured Logging
description: Monitor HyperII v3.0 latency, RAM, CPCP priority lanes, and five-layer security events with OpenTelemetry, Prometheus, and Grafana LGTM.
---

HyperII is built for zero-blindspot observability using **OpenTelemetry (OTLP)**, **Prometheus**, and **Grafana LGTM** (`docker_stats`, structured JSON logs, and per-layer security counters).

## Key Telemetry Signals to Dashboards

| Category | Signals to Monitor | Healthy Production Target |
| :--- | :--- | :--- |
| **Throughput & Latency** | Request rate (`req/s`), `p50` / `p95` / `p99` frame latency | `< 20 ms` p95 under `1.0 vCPU` saturation |
| **Resource Envelope** | Container RSS RAM, CPU throttling (`ms/s`), open tunnels | `< 64 MiB` steady-state RAM; `0 ms/s` throttling |
| **Layer 1 & 2 Security** | `AEAD_TAG_FAIL`, `REPLAY_DROPPED`, `FLIP_DEDUPLICATED` | Alert on spikes in `AEAD_TAG_FAIL` or `REPLAY_DROPPED` |
| **Layer 4 Capabilities** | `HCAP_HOLDER_MISMATCH`, `HCAP_REVOKED_CCBF`, CCBF epoch | Immediate alert on `HCAP_HOLDER_MISMATCH` |
| **Layer 5 AI Safety** | `0x05` Taint rejections, `0x04` Enclave rejections | Audit trail persisted for every `0x04` / `0x05` event |

## Structured Security Logging Best Practices

- Emit structured JSON logs containing `event_code`, `layer`, `session_hgei`, `opcode`, and `decision` — **never** log plaintext payloads, raw `HCapTokenV3` secrets, X-Wing private keys, or `.env` credentials.
- Alert on sustained `AEAD_TAG_FAIL` or `HCAP_HOLDER_MISMATCH` bursts per source IP to detect active MITM or credential-stuffing probes.
- Track `P3` bulk export memory separately from `P1` interactive latency to verify CPCP priority isolation continuously.
