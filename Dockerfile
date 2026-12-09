FROM ubuntu:24.04

ARG TARGETARCH
ARG BIN_DIR=dist/linux

LABEL org.opencontainers.image.title="Vaelspire" \
      org.opencontainers.image.description="Lightweight Rust Open-Core Identity & Auth Platform by Neotales" \
      org.opencontainers.image.source="https://github.com/neotales/vaelspire" \
      org.opencontainers.image.documentation="https://vaelspire.dev" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 vaelspire \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin vaelspire \
    && mkdir -p /data \
    && chown -R 10001:10001 /data

COPY ${BIN_DIR}/${TARGETARCH}/vaelspire /usr/local/bin/vaelspire
RUN chmod 0755 /usr/local/bin/vaelspire

WORKDIR /data
EXPOSE 8080
ENV VAELSPIRE_BIND=0.0.0.0:8080 \
    VAELSPIRE_DATABASE_URL=/data/vaelspire.db
USER 10001:10001

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/readyz || exit 1

ENTRYPOINT ["/usr/local/bin/vaelspire"]
CMD ["serve"]
