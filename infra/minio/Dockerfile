ARG MINIO_VERSION=RELEASE.2025-10-15T17-29-55Z

FROM golang:1.24-bookworm AS builder

ARG MINIO_VERSION

# MinIO Community is source-only. Build the pinned upstream release instead of
# relying on an unmaintained precompiled community image.
RUN CGO_ENABLED=0 go install github.com/minio/minio@${MINIO_VERSION}

FROM debian:bookworm-slim

ARG MINIO_VERSION

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin minio \
    && mkdir -p /data \
    && chown -R minio:minio /data

COPY --from=builder /go/bin/minio /usr/local/bin/minio

LABEL org.opencontainers.image.title="Skill Square MinIO Community"
LABEL org.opencontainers.image.source="https://github.com/minio/minio"
LABEL org.opencontainers.image.version="${MINIO_VERSION}"
LABEL org.opencontainers.image.licenses="AGPL-3.0"

USER minio
EXPOSE 9000 9001
VOLUME ["/data"]
ENTRYPOINT ["minio"]
CMD ["server", "/data", "--console-address", ":9001"]
