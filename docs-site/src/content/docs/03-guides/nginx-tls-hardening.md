---
title: Nginx & TLS Hardening
description: Configure edge reverse proxies cleanly in front of HyperII WebSocket/binary endpoints without introducing proxy buffering or breaking end-to-end encryption.
---

HyperII provides **application-layer end-to-end post-quantum encryption** (X-Wing + ChaCha20-Poly1305) inside its binary tunnel. Running TLS 1.3 at Nginx or Cloudflare in front of HyperII adds defense-in-depth transport protection and satisfies browser Secure Context requirements for WebAssembly and WebCrypto APIs.

## Critical Reverse Proxy Settings

When proxying HyperII over HTTPS/WSS through Nginx:

1. **Disable Proxy Buffering** so `P0` control/revocation frames and `P3` streaming exports flush immediately without buffering tens of megabytes in Nginx RAM.
2. **Preserve WebSocket Upgrade Headers** (`Upgrade` and `Connection "upgrade"`) for the `/hyperii` binary tunnel path.
3. **Enforce TLS 1.3 and Strict HSTS** while avoiding unnecessary compression (`gzip off;` on binary tunnel paths) to prevent CRIME/BREACH side-channels and wasted CPU on already-encrypted AEAD ciphertext.

## Reference Nginx Server Block

```nginx
server {
    listen 443 ssl http2;
    server_name app.example.internal;

    ssl_protocols TLSv1.3;
    ssl_prefer_server_ciphers off;
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;

    # HyperII Encrypted Binary Tunnel
    location /hyperii {
        proxy_pass https://hyperii-backend:4000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        proxy_buffering off;
        proxy_request_buffering off;
        gzip off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

## SAN Coverage for Local & Staging Labs

When testing across LAN VMs or container bridges, include `DNS:localhost`, your backend container DNS name, `IP:127.0.0.1`, and your host LAN IP in the leaf certificate Subject Alternative Names (SANs). Never commit private `.key` or `.pem` files to Git.
