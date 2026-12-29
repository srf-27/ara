# The verification driver supplies only the allowlisted workspace build inputs.
# Image digests and Cargo.lock checksums do not imply signatures or bit-for-bit reproducibility.
# Docker Hub official multi-platform index; checked linux/amd64 child:
# sha256:4c2fd73ef19c5ef9d54bee03b06b2839a392604fbfcd578ed948b71b37c1d7fb
FROM docker.io/library/rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS builder
ENV RUSTUP_AUTO_INSTALL=0
RUN --network=none rustup run 1.95.0 rustc --version && rustup run 1.95.0 cargo --version
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY apps/ apps/
COPY migrations/*.sql migrations/
RUN cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu
RUN --network=none cargo +1.95.0 build --release --frozen -p ara-control

# This disposable fixture accepts a larger runtime to avoid unpinned package installs.
FROM docker.io/library/rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1
WORKDIR /app
COPY --from=builder /src/target/release/ara-control /app/ara-control
COPY migrations/*.sql /app/migrations/
COPY deploy/control/bootstrap-directory.json /app/bootstrap-directory.json
USER 65532:65532
RUN --network=none curl --version && grep -q '^-----BEGIN CERTIFICATE-----$' /etc/ssl/certs/ca-certificates.crt
EXPOSE 8080
ENTRYPOINT ["/app/ara-control"]
