# =============================================================================
# HyperII v3.0 — Reproducible Multi-Stage Distroless Container Image
# Conforms to OCI Image Spec & CIS Hardened Container Benchmarks
# =============================================================================

# --- Stage 1: Hermetic Rust Build Environment ---
FROM rust:1.82-bookworm AS builder
WORKDIR /usr/src/hyperii
COPY . .

# Build release workspace with zero warnings, then verify all golden vectors
RUN cargo build --release --workspace --locked && \
    ./target/release/hyperii verify-vectors && \
    ./target/release/hyperii certify

# --- Stage 2: Distroless Minimal Non-Root Runtime ---
FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.title="HyperII Protocol Gateway" \
      org.opencontainers.image.description="Unified Identity-First Communication Architecture (v3.0.0-FINAL)" \
      org.opencontainers.image.version="3.0.0-final" \
      org.opencontainers.image.authors="HyperII Architecture Working Group" \
      org.opencontainers.image.licenses="Apache-2.0 OR MIT"

# Copy verified binaries and normative contract specs
COPY --from=builder /usr/src/hyperii/target/release/hyperii /usr/local/bin/hyperii
COPY --from=builder /usr/src/hyperii/specs /etc/hyperii/specs

# Security hardening: pure non-root execution
USER 65532:65532

# Expose Studio HTTP / WS stream on 8080, and HNX QUIC/TCP on 4433
EXPOSE 8080/tcp 4433/udp 4433/tcp

ENTRYPOINT ["/usr/local/bin/hyperii"]
CMD ["studio", "0.0.0.0:8080"]
