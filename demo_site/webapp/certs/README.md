# Local Self-Signed TLS Certificates

Used by `legacy-backend` for HTTPS (`:3001`) and WSS (`:3002`) so Legacy REST/WS runs over TLS for fair comparison.

- `server.crt`: Self-signed X.509 certificate (`CN=localhost`, SAN: `DNS:localhost`, `DNS:legacy-api`, `IP:127.0.0.1`, `IP:192.168.19.1`)
- `server.key`: 2048-bit RSA private key (PEM, ignored by `.gitignore`)

To regenerate with OpenSSL:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
  -keyout certs/server.key -out certs/server.crt \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,DNS:legacy-api,IP:127.0.0.1,IP:192.168.19.1"
```
