# The verification driver supplies only the allowlisted workspace build inputs.
FROM rust:1.95.0-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY apps/ apps/
RUN cargo +1.95.0 build --release --locked -p ara-control

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /src/target/release/ara-control /app/ara-control
COPY migrations/*.sql /app/migrations/
COPY deploy/control/bootstrap-directory.json /app/bootstrap-directory.json
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/app/ara-control"]
