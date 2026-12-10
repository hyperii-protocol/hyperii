---
title: Docker & GHCR Deployment
description: Deploy the hardened distroless HyperII gateway container from GitHub Container Registry (ghcr.io) with minimal privileges.
---

HyperII builds a reproducible, multi-stage **distroless non-root** OCI container image (`gcr.io/distroless/cc-debian12:nonroot`, `UID 65532:65532`) published automatically via GitHub Actions to **GitHub Container Registry (GHCR)**.

## Pull & Run from GHCR

```bash
docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.0.0-rc.4

docker run --rm -d \
  --name hyperii-server \
  --cpus="1.0" \
  --memory="512m" \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -p 8080:8080 \
  -p 4433:4433/tcp \
  -p 4433:4433/udp \
  ghcr.io/hyperii-protocol/hyperii-server:v3.0.0-rc.4
```

## Verify Container Conformance Locally

Every container image runs both `hyperii verify-vectors` and `hyperii certify` during its Docker build stage before the binary is copied into the final distroless runtime layer. You can re-run the self-check at any time:

```bash
docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.0.0-rc.4 verify-vectors
docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.0.0-rc.4 certify
```

## Recommended Docker Compose Resource Profile

HyperII sustains **`2,875.90 req/s`** and **`2.254 MiB`** steady-state streaming export memory inside a strict `1.0 vCPU / 512 MiB` budget:

```yaml
services:
  hyperii-server:
    image: ghcr.io/hyperii-protocol/hyperii-server:v3.0.0-rc.4
    restart: unless-stopped
    read_only: true
    user: "65532:65532"
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    deploy:
      resources:
        limits:
          cpus: "1.0"
          memory: 512M
    ports:
      - "8080:8080"
      - "4433:4433/tcp"
      - "4433:4433/udp"
```

Next, review [Nginx & TLS Hardening](/03-guides/nginx-tls-hardening/) for edge deployment guidance.
