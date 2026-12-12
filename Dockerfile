FROM rust:1.96-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/
COPY src/ ./src/
COPY admin/ ./admin/
RUN cargo build --release --locked -p ycall-web

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 ycall \
    && useradd --uid 10001 --gid ycall --no-create-home ycall \
    && mkdir -p /app/data \
    && chown 10001:10001 /app/data
WORKDIR /app
COPY --from=build /src/target/release/ycall-web /usr/local/bin/ycall-web
USER 10001:10001
ENV YCALL_WEB_BIND=0.0.0.0:3042 YCALL_WEB_DATABASE=/app/data/tsw.sqlite3 YCALL_WEB_MASTER_KEY=/app/data/master.key
EXPOSE 3042/tcp 3043/tcp
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl --fail --silent --max-time 3 http://127.0.0.1:3042/api/health > /dev/null || exit 1
STOPSIGNAL SIGTERM
ENTRYPOINT ["ycall-web"]
CMD ["serve"]
