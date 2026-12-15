# The verification driver supplies only the allowlisted workspace build inputs.
# Base image digests fix content, not signatures or the networked APT/Cargo inputs.
# This local fixture is not an offline or bit-for-bit reproducible build.
# Docker Hub official multi-platform index; checked linux/amd64 child:
# sha256:4c2fd73ef19c5ef9d54bee03b06b2839a392604fbfcd578ed948b71b37c1d7fb
FROM docker.io/library/rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY apps/ apps/
RUN cargo +1.95.0 build --release --locked -p ara-control

# Docker Hub official multi-platform index; checked linux/amd64 child:
# sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f
FROM docker.io/library/debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /src/target/release/ara-control /app/ara-control
COPY migrations/*.sql /app/migrations/
COPY deploy/control/bootstrap-directory.json /app/bootstrap-directory.json
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/app/ara-control"]
