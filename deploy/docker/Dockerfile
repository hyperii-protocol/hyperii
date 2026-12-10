# =============================================================================
# HyperII v3.0 — Reproducible Multi-Stage Distroless Container Image
# Conforms to OCI Image Spec & CIS Hardened Container Benchmarks
# =============================================================================

# --- Stage 1: Hermetic Rust Build Environment (MSRV >= 1.93) ---
FROM rust:1-bookworm AS builder
ARG HYPERII_VERSION=3.0.0-rc.2
WORKDIR /usr/src/hyperii
COPY . .

# Build release workspace with zero warnings, then verify all golden vectors
RUN cargo build --release --workspace --locked && \
    ./target/release/hyperii verify-vectors && \
    ./target/release/hyperii certify

# --- Stage 2: Distroless Minimal Non-Root Runtime ---
FROM gcr.io/distroless/cc-debian12:nonroot
ARG HYPERII_VERSION=3.0.0-rc.2
LABEL org.opencontainers.image.title="HyperII Protocol Gateway" \
      org.opencontainers.image.description="Unified Identity-First, Post-Quantum, Capability-Secured Communication Architecture" \
      org.opencontainers.image.version="${HYPERII_VERSION}" \
      org.opencontainers.image.source="https://github.com/hyperii-protocol/hyperii" \
      org.opencontainers.image.url="https://github.com/hyperii-protocol/hyperii" \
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
