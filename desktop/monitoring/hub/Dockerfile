FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked

FROM debian:bookworm-slim
COPY --from=builder /src/target/release/fleet-monitor-api /usr/local/bin/
ENV LISTEN_ADDR=0.0.0.0:8080 SERVERS_FILE=/app/servers.json
USER 65534:65534
CMD ["fleet-monitor-api"]
