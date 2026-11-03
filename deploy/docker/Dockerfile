# =============================================================================
# HyperII v3.0 — Reproducible Multi-Stage Distroless Container Image
# =============================================================================
FROM rust:1.82-bookworm AS builder
WORKDIR /usr/src/hyperii
COPY . .
RUN cargo build --release --workspace --locked && \
    ./target/release/hyperii verify-vectors

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /usr/src/hyperii/target/release/hyperii /usr/local/bin/hyperii
COPY --from=builder /usr/src/hyperii/specs /etc/hyperii/specs
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/hyperii"]
CMD ["verify-vectors"]
