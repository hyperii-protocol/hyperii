---
source_url: "https://hyperii.pages.dev/06-operations/production-runbook/"
markdown_url: "https://hyperii.pages.dev/raw/06-operations/production-runbook.md"
title: "Production Runbook"
section: "Operations & Governance"
version: "3.0.0"
description: "Day-2 operational runbook for deploying, rotating keys, revoking compromised capabilities, and verifying HyperII v3.0 in production."
---

This runbook covers routine production operations and incident response for HyperII v3.0 deployments.

## Pre-Deployment Verification Checklist

1. Confirm container image digest matches a signed release tag (`ghcr.io/hyperii-protocol/hyperii-server:v3.0.0`) and verify `@hyperii/client` SLSA provenance:
   ```bash
   npm audit signatures
   npm view @hyperii/client@3.0.0 dist.attestations --json
   ```
2. Run built-in self-verification before shifting traffic:
   ```bash
   docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.0.0 verify-vectors
   docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.0.0 certify
   ```
3. Verify reverse proxy has `proxy_buffering off` and `gzip off` on `/hyperii`.
4. Confirm database connection pool limits match container memory quotas (`512 MiB` minimum recommended).

## Incident Response Procedures

### Compromised Client Device or Delegated Token
1. Identify the compromised root or child `token_id` from structured session logs.
2. Issue a **CCBF revocation** on CPCP Lane `P0`.
3. Confirm subsequent requests from the compromised token return `HCAP_REVOKED_CCBF` within `< 1 ms`.

### Elevated `AEAD_TAG_FAIL` Alerts
1. Correlate source IP addresses against edge proxy logs.
2. Verify no intermediate load balancer or WAF rule was enabled with payload rewriting or WebSocket compression on `/hyperii`.
3. If isolated to a single external source, block the source IP at the edge WAF; HyperII sessions remain unharmed.

### Repeated `0x04` (TOCTOU) or `0x05` (AI Taint) Violations
1. Capture the offending `session_hgei`, `action_name`, and target resource ID from the audit log.
2. Revoke the associated AI agent's `HCapTokenV3` via CCBF immediately if unexpected parameter mutation (`0x04`) is observed.
3. Inspect the upstream triage pipeline to verify no unsanitized prompt stream is bypassing the contract sanitizer.
