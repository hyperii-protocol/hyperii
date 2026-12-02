# syntax=docker/dockerfile:1.7
# Multi-stage release build for StandardDispatch HyperII v3.0 Modular Rust Backend.
# Build context: repository root (`HyperII_API`) so Cargo links real locked `crates/hyperii-*`.

FROM rust:1-bookworm AS builder

WORKDIR /workspace

# Copy real locked HyperII v3.0 workspace crates required by hyperii-backend
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# Copy modular StandardDispatch HyperII backend & idempotent PostgreSQL schema
COPY demo_site/hyperii-webapp/hyperii-backend ./demo_site/hyperii-webapp/hyperii-backend
COPY demo_site/hyperii-webapp/db/init.sql ./demo_site/hyperii-webapp/db/init.sql

WORKDIR /workspace/demo_site/hyperii-webapp/hyperii-backend

# Compile release binary natively linked against real HyperII v3.0 crates
RUN cargo build --release --bin hyperii-backend

# Minimal runtime image tuned for 1.0 vCPU / 512 MiB Docker resource cap
FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /workspace/demo_site/hyperii-webapp/hyperii-backend/target/release/hyperii-backend /app/hyperii-backend
COPY --from=builder /workspace/demo_site/hyperii-webapp/db/init.sql /app/db/init.sql

ENV BIND_HOST=0.0.0.0 \
    HYPERII_PORT=4000 \
    TLS_ENABLED=true \
    TLS_CERT_PATH=/app/certs/server.crt \
    TLS_KEY_PATH=/app/certs/server.key \
    INIT_SQL_PATH=/app/db/init.sql

EXPOSE 4000

HEALTHCHECK --interval=10s --timeout=5s --start-period=15s --retries=12 \
  CMD curl -ksSf https://127.0.0.1:4000/api/hyperii/health > /dev/null || exit 1

CMD ["/app/hyperii-backend"]
