# Multi-stage build for StandardDispatch HyperII v3.0 Post-Quantum Rust Backend
# Build context: repository root (../..) so local workspace crates (hyperii-crypto, hyperii-hes, hyperii-hnx, hyperii-wasm) are compiled directly.
FROM rust:1-bookworm AS builder

WORKDIR /workspace

# Copy core HyperII v3.0 crates & workspace manifest
COPY Cargo.toml Cargo.lock ./
COPY crates/hyperii-crypto ./crates/hyperii-crypto
COPY crates/hyperii-hes ./crates/hyperii-hes
COPY crates/hyperii-hnx ./crates/hyperii-hnx
COPY crates/hyperii-hcs ./crates/hyperii-hcs
COPY crates/hyperii-wasm ./crates/hyperii-wasm

# Copy HyperII backend service
COPY demo_site/webapp/hyperii-backend ./demo_site/webapp/hyperii-backend

WORKDIR /workspace/demo_site/webapp/hyperii-backend
RUN cargo build --release

FROM debian:bookworm-slim AS runner
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app

COPY --from=builder /workspace/demo_site/webapp/hyperii-backend/target/release/standarddispatch-hyperii-backend /usr/local/bin/hyperii-backend
COPY demo_site/webapp/hyperii-backend/generated ./generated

ENV BIND_HOST=0.0.0.0
ENV HYPERII_PORT=4000
ENV TLS_ENABLED=true
ENV TLS_CERT_PATH=/app/certs/server.crt
ENV TLS_KEY_PATH=/app/certs/server.key

EXPOSE 4000

CMD ["/usr/local/bin/hyperii-backend"]
