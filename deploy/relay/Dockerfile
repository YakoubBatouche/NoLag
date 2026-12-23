FROM rust:1.100.1-bookworm AS builder
WORKDIR /workspace
COPY . .
RUN cargo build --release -p nolag-relay

FROM debian:bookworm-slim
RUN useradd --system --uid 65532 --home-dir /nonexistent --shell /usr/sbin/nologin nolag
COPY --from=builder /workspace/target/release/nolag-relay /usr/local/bin/nolag-relay
COPY --from=builder /workspace/target/release/nolag-relay-keygen /usr/local/bin/nolag-relay-keygen
USER 65532:65532
EXPOSE 4434/udp
EXPOSE 8088/tcp
ENTRYPOINT ["/usr/local/bin/nolag-relay"]
CMD ["--bind", "0.0.0.0:4434", "--health-bind", "127.0.0.1:8088", "--policy", "/etc/nolag/relay-policy.json"]
