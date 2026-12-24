# syntax=docker/dockerfile:1
#
# From-source image — the canonical recipe for `docker build`
# locally and the PR docker-build check. The RELEASE pipeline does NOT use this
# file; it assembles a multi-arch image from the already-compiled release
# binaries (docker/release.Dockerfile) to avoid recompiling the same artifact.
#
# aws-lc-rs (the pinned rustls crypto provider) compiles C, so the builder needs
# cmake + clang. The runtime is distroless/cc (glibc + libgcc/libstdc++).

# rust-toolchain.toml makes cargo fetch and use the current stable Rust.
FROM rust:1.87-bookworm AS builder
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake clang \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# Release profile already strips + thin-LTOs (see workspace Cargo.toml).
# The cache mount keeps the downloaded crates for the next build on this machine.
RUN --mount=type=cache,sharing=locked,target=/usr/local/cargo/registry \
    cargo build -p vibecast-cli --release --locked

FROM gcr.io/distroless/cc-debian13:nonroot
LABEL org.opencontainers.image.source="https://github.com/emilsvennesson/vibecast"
LABEL org.opencontainers.image.description="Native Google Cast receiver"
LABEL org.opencontainers.image.licenses="MIT"
COPY --from=builder /src/target/release/vibecast /usr/local/bin/vibecast
# Only the player bridge (8010) has a fixed port: the OS assigns those of each
# receiver. mDNS discovery needs host networking: `docker run --network host ...`.
EXPOSE 8010
ENTRYPOINT ["/usr/local/bin/vibecast"]
