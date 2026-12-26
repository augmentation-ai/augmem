# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# Multi-stage clean-room build for augmem MCP stdio server (Glama / OCI compatible).
# Loopback/stdio-only, non-root runtime, zero telemetry, zero bundled model weights.

# Supply-chain pin policy (SEC-T4-007): all FROM base images must be pinned by @sha256:<64-hex> digest.
# DEBIAN_RUNTIME_IMAGE reuses the verified Debian 12 digest already pinned in .github/workflows/release.yml.
ARG RUST_BUILDER_IMAGE=rust:bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
ARG DEBIAN_RUNTIME_IMAGE=debian@sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75

FROM ${RUST_BUILDER_IMAGE} AS builder
ARG RUST_BUILDER_IMAGE
RUN case "$RUST_BUILDER_IMAGE" in \
        *[[:space:]]*) echo "error: RUST_BUILDER_IMAGE must not contain whitespace" >&2; exit 1 ;; \
        *@sha256:0000000000000000000000000000000000000000000000000000000000000000) \
          echo "error: RUST_BUILDER_IMAGE must not use an all-zero placeholder digest" >&2; exit 1 ;; \
        *@sha256:*) \
          printf '%s\n' "$RUST_BUILDER_IMAGE" | grep -Eq '^[^[:space:]]+@sha256:[0-9a-f]{64}$' || { echo "error: RUST_BUILDER_IMAGE must be pinned by @sha256:<64-hex>" >&2; exit 1; } ;; \
        *) echo "error: RUST_BUILDER_IMAGE must be pinned by @sha256:<64-hex>" >&2; exit 1 ;; \
      esac
ARG TARGETARCH
RUN case "$TARGETARCH" in amd64|arm64) ;; *) exit 1 ;; esac
WORKDIR /src

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates pkg-config build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY rust-toolchain.toml ./
RUN rustup toolchain install 1.100.1 --profile minimal --no-self-update \
    && rustup default 1.100.1

COPY augvault ./augvault
COPY skills ./skills
COPY engine ./engine
COPY encoder ./encoder
COPY models-rs-kalm-ssd ./models-rs-kalm-ssd
COPY v3 ./v3
COPY vendor ./vendor
COPY config ./config
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md LICENSING.md PRIVACY.md ./

WORKDIR /src/engine
ENV CARGO_TARGET_DIR=/src/target
ENV RUSTFLAGS="--remap-path-prefix=/src=/build -C strip=symbols"
RUN cargo build --jobs 3 --locked --release --features v3-monolith --bin augmem \
    && /src/target/release/augmem --help >/dev/null

FROM ${DEBIAN_RUNTIME_IMAGE} AS runtime
ARG DEBIAN_RUNTIME_IMAGE
RUN case "$DEBIAN_RUNTIME_IMAGE" in \
        *[[:space:]]*) echo "error: DEBIAN_RUNTIME_IMAGE must not contain whitespace" >&2; exit 1 ;; \
        *@sha256:0000000000000000000000000000000000000000000000000000000000000000) \
          echo "error: DEBIAN_RUNTIME_IMAGE must not use an all-zero placeholder digest" >&2; exit 1 ;; \
        *@sha256:*) \
          printf '%s\n' "$DEBIAN_RUNTIME_IMAGE" | grep -Eq '^[^[:space:]]+@sha256:[0-9a-f]{64}$' || { echo "error: DEBIAN_RUNTIME_IMAGE must be pinned by @sha256:<64-hex>" >&2; exit 1; } ;; \
        *) echo "error: DEBIAN_RUNTIME_IMAGE must be pinned by @sha256:<64-hex>" >&2; exit 1 ;; \
      esac
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git libgcc-s1 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 augmem \
    && useradd --system --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin augmem \
    && install -d -m 0700 -o 10001 -g 10001 /data

COPY --from=builder /src/target/release/augmem /usr/local/bin/augmem
COPY skills /usr/share/augmem/skills
COPY templates/AGENTS.md /usr/share/augmem/AGENTS.md
COPY --from=builder /src/LICENSE /usr/share/doc/augmem/LICENSE
COPY --from=builder /src/NOTICE /src/THIRD_PARTY_NOTICES.md /src/LICENSING.md /src/PRIVACY.md /usr/share/doc/augmem/
COPY --chmod=0755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod -R a+rX /usr/share/augmem /usr/share/doc/augmem
USER 10001:10001
WORKDIR /data
VOLUME ["/data"]

LABEL org.opencontainers.image.title="augmem" \
      org.opencontainers.image.description="Local-first long-term memory engine for AI agents written in native Rust (MCP stdio)." \
      org.opencontainers.image.url="https://github.com/augmentation-ai/augmem" \
      org.opencontainers.image.source="https://github.com/augmentation-ai/augmem" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      io.modelcontextprotocol.server.name="io.github.augmentation-ai/augmem"

ENV AUGMEM_STORE=/data/memory.store AUGMEM_MODELS=/data/models

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
