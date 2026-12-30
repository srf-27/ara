FROM docker.io/library/rust:1.95.0-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY apps/ apps/
RUN cargo +1.95.0 build --release --locked -p ara-control

FROM docker.io/library/debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /src/target/release/ara-control /app/ara-control
RUN mkdir -p /var/lib/ara && chown 65532:65532 /var/lib/ara
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/app/ara-control"]
