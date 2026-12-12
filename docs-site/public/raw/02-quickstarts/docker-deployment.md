---
source_url: "https://hyperii.pages.dev/02-quickstarts/docker-deployment/"
markdown_url: "https://hyperii.pages.dev/raw/02-quickstarts/docker-deployment.md"
title: "Docker & GHCR Deployment"
section: "Installation & Quickstarts"
version: "3.0.0"
description: "Deploy the hardened distroless HyperII gateway container from GitHub Container Registry (ghcr.io) with minimal privileges."
---

> **Plain-English Summary**
**What you'll run:** Pull the official, read-only HyperII `v3.0.0` container from GitHub Container Registry, verify its built-in cryptographic self-check, and run it inside a tight `1.0 vCPU / 512 MiB` budget.

*Compare all installation paths in the [Installation Guide](/02-quickstarts/installation/), or install Docker Desktop / Linux Docker Engine in Step 6 of [Complete Environment Setup](/02-quickstarts/environment-setup/).*

HyperII builds a reproducible, multi-stage **distroless non-root** OCI container image (`gcr.io/distroless/cc-debian12:nonroot`, `UID 65532:65532`) published automatically via GitHub Actions to **GitHub Container Registry (GHCR)**.

## Pull & Run from GHCR

```bash
docker pull ghcr.io/hyperii-protocol/hyperii-server:v3.0.0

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
  ghcr.io/hyperii-protocol/hyperii-server:v3.0.0
```

## Verify Container Conformance Locally

Every container image runs both `hyperii verify-vectors` and `hyperii certify` during its Docker build stage before the binary is copied into the final distroless runtime layer. You can re-run the self-check at any time:

```bash
docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.0.0 verify-vectors
docker run --rm ghcr.io/hyperii-protocol/hyperii-server:v3.0.0 certify
```

### Expected Verification Output

```text
[PASS] X-Wing + ChaCha20-Poly1305 test vectors verified
[PASS] HES-Aligned v3 framing & 64-pkt anti-replay verified
[PASS] Conformance certification suite passed (0 failures)
```

> **Troubleshooting Common Issues**
- **Port already in use (`8080` or `4433`):** Map a different host port such as `-p 18080:8080` while keeping the container port `8080` unchanged.
- **Permission denied on bind mounts:** Because the image runs as non-root `UID 65532:65532` with `--read-only`, mount TLS certificates read-only (`:ro`) and readable by `65532`.

## Recommended Docker Compose Resource Profile

HyperII sustains **`2,875.90 req/s`** and **`2.254 MiB`** steady-state streaming export memory inside a strict `1.0 vCPU / 512 MiB` budget:

```yaml
services:
  hyperii-server:
    image: ghcr.io/hyperii-protocol/hyperii-server:v3.0.0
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
