# Sovereign Comms v1.1.0 — Public-Internet Hardened Blind PQ Relay Container
# Multi-stage build: compiles statically-linked release binary, runs as non-root UID 10001.

FROM rust:1.100-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release -p mesh-comms --bin sovereign-comms

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin smesh

COPY --from=builder /src/target/release/sovereign-comms /usr/local/bin/sovereign-comms
RUN chmod 0555 /usr/local/bin/sovereign-comms

USER 10001:10001
EXPOSE 29443 29090

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:29090/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/sovereign-comms"]
CMD [ \
  "relay", \
  "--bind", "0.0.0.0:29443", \
  "--tls-cert", "/etc/sovereign-comms/certs/fullchain.pem", \
  "--tls-key", "/etc/sovereign-comms/certs/privkey.pem", \
  "--pow-bits", "14", \
  "--rate-limit", "120", \
  "--metrics-bind", "0.0.0.0:29090" \
]
