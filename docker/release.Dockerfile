# syntax=docker/dockerfile:1
#
# Release image: assembled from the standalone Linux binaries already built by
# the build-linux matrix (release.yml) — no recompilation. The release job uses
# a dedicated build context (a staging dir) holding only `linux/<arch>/vibecast`
# plus this file, so buildx picks the right binary per platform via TARGETARCH.
#
# Runtime is distroless/cc (glibc + libgcc/libstdc++), which satisfies the
# glibc-linked, aws-lc-rs-static binary.

FROM gcr.io/distroless/cc-debian13:nonroot
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/emilsvennesson/vibecast"
LABEL org.opencontainers.image.description="Native Google Cast receiver"
LABEL org.opencontainers.image.licenses="MIT"
COPY linux/${TARGETARCH}/vibecast /usr/local/bin/vibecast
# Only the player bridge (8010) has a fixed port: the OS assigns those of each
# receiver. mDNS discovery needs host networking: `docker run --network host ...`.
EXPOSE 8010
ENTRYPOINT ["/usr/local/bin/vibecast"]
