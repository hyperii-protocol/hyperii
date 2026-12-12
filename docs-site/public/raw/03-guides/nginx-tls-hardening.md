---
source_url: "https://hyperii.pages.dev/03-guides/nginx-tls-hardening/"
markdown_url: "https://hyperii.pages.dev/raw/03-guides/nginx-tls-hardening.md"
title: "Nginx & TLS Hardening"
section: "Engineering Guides"
version: "3.0.0"
description: "Configure Nginx, Cloudflare, and reverse proxies in front of HyperII v3.0 servers with proxy_buffering off, gzip off, WebSocket upgrade, and TLS 1.3."
---

> **Plain-English Summary**
**Why proxy configuration matters:** HyperII frames are already encrypted and compact binary packets. If a reverse proxy like Nginx tries to **gzip-compress** or **buffer** binary WebSocket/stream frames, it wastes CPU, adds tail latency, or alters raw bytes—causing `AEAD_TAG_FAIL`. Three simple Nginx directives keep traffic fast and bit-exact.

## 1. Plain-English Rules for Reverse Proxies

Think of Nginx in front of HyperII like a **high-speed toll booth** for sealed armored trucks:
- **Do NOT open or re-pack the cargo (`gzip off`):** HyperII payloads are already encrypted (`ChaCha20-Poly1305`), which is mathematically incompressible. Running gzip wastes CPU and can corrupt binary framing.
- **Do NOT hold trucks in a parking lot (`proxy_buffering off`):** Disable response buffering so `P0` instant revocations (`CCBF`) and `P3` 50 MiB streaming exports flow in real time with constant low RAM.
- **Keep persistent binary tunnels open (`Upgrade` / `Connection`):** Forward WebSocket/binary stream headers cleanly over HTTP/1.1 to the upstream HyperII Rust server.

---

## 2. Production-Ready Nginx Configuration

```nginx
server {
    listen 443 ssl http2;
    server_name api.example.com;

    # Modern TLS 1.3 + strong TLS 1.2 ciphers
    ssl_certificate     /etc/nginx/certs/fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/privkey.pem;
    ssl_protocols       TLSv1.3 TLSv1.2;
    ssl_prefer_server_ciphers off;

    # Security response headers
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;

    # HyperII Binary / WebSocket Endpoint
    location /hyperii {
        proxy_pass https://127.0.0.1:4000;
        proxy_http_version 1.1;

        # Mandatory: preserve WebSocket & binary streaming tunnels
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        # Mandatory: ZERO buffering & ZERO re-compression on encrypted binary frames
        proxy_buffering off;
        proxy_request_buffering off;
        gzip off;

        # Keep long-lived sessions healthy
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

---

## 3. Local Development & LAN TLS Certificates

### Avoiding Browser Certificate Errors Locally
When running locally or across a LAN testbed (such as testing from a second laptop or Burp Suite proxy), generate a local certificate whose **Subject Alternative Names (SANs)** explicitly cover:
- `DNS:localhost`
- `IP:127.0.0.1`
- Your container DNS hostname (e.g., `DNS:hyperii-backend`)
- Your local LAN IP if testing across devices

### Verifying Nginx Before Reloading

```bash
sudo nginx -t
sudo systemctl reload nginx
```

---

## 4. Common Proxy Pitfalls & Fixes

| Symptom | Likely Proxy Cause | Fix |
| :--- | :--- | :--- |
| **`AEAD_TAG_FAIL` behind Nginx/CDN** | Proxy rewrote body encoding or injected HTML error page | Ensure `gzip off;`, `proxy_buffering off;`, and confirm upstream returns raw binary `200`/`101`. |
| **WebSocket disconnects every 60 seconds** | Default `proxy_read_timeout 60s` | Raise `proxy_read_timeout 3600s;` and send periodic `P0` health keepalives. |
| **50 MiB `P3` export stalls or spikes Nginx disk** | `proxy_buffering on` writing temp files to `/var/cache/nginx` | Set `proxy_buffering off;` and `proxy_request_buffering off;`. |
| **Client cannot connect over TLS 1.3** | Legacy `ssl_protocols TLSv1.2;` config | Enable `ssl_protocols TLSv1.3 TLSv1.2;`. |

## Related Documentation
- Container deployment: [Docker & GHCR Deployment](/02-quickstarts/docker-deployment/)
- Production checklist: [Production Runbook](/06-operations/production-runbook/)
