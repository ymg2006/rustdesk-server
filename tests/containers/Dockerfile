FROM docker.io/library/rust:1-bookworm

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    libx11-dev libwayland-dev libxkbcommon-dev libsodium-dev musl-tools pkg-config python3 openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN rustup component add llvm-tools-preview \
    && rustup target add x86_64-unknown-linux-musl \
    && cargo install cargo-llvm-cov --version 0.9.2 --locked

WORKDIR /work
ENTRYPOINT ["bash", "-c", "cp /runner/run.sh /tmp/run-tests.sh && exec flock /cache/coverage.lock bash /tmp/run-tests.sh"]
