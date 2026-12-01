FROM rust:1-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN --mount=type=secret,id=fleet-build-ca \
    if [ -f /run/secrets/fleet-build-ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/fleet-build-ca > /tmp/fleet-build-ca.pem; \
      export CARGO_HTTP_CAINFO=/tmp/fleet-build-ca.pem; \
    fi; \
    cargo build --release --locked

FROM debian:bookworm-slim
COPY --from=builder /src/target/release/fleet-monitor-api /usr/local/bin/
RUN install -d -o 65534 -g 65534 /app/fleet-alerts && touch /app/fleet-alerts/.keep
ENV LISTEN_ADDR=0.0.0.0:8080 SERVERS_FILE=/app/servers.json
USER 65534:65534
CMD ["fleet-monitor-api"]
