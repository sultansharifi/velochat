# Velochat v2 server image. Build from the v2/ directory:
#   docker build -f deploy/server.Dockerfile -t velochat-server .
# Contains the API server and the offline velochat-certgen tool. Runs as an
# unprivileged user; holds no secrets (they come from the environment).

FROM rust:1.93-bookworm AS build
RUN apt-get update -q \
 && apt-get install -y -q --no-install-recommends protobuf-compiler \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --locked --release -p velochat-server --bins \
 && install -D -m 0755 target/release/velochat-server /out/velochat-server \
 && install -D -m 0755 target/release/velochat-certgen /out/velochat-certgen

FROM debian:bookworm-slim
RUN apt-get update -q \
 && apt-get install -y -q --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin velochat \
 && install -d -o velochat -g velochat -m 0700 /var/lib/velochat/attachments /var/lib/velochat/backups
COPY --from=build /out/ /usr/local/bin/
USER velochat
ENV VELOCHAT_BIND=127.0.0.1:8080 \
    VELOCHAT_ATTACHMENT_DIR=/var/lib/velochat/attachments \
    VELOCHAT_BACKUP_DIR=/var/lib/velochat/backups
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1
COPY db/migrations /usr/share/velochat/migrations
ENTRYPOINT ["/usr/local/bin/velochat-server"]
