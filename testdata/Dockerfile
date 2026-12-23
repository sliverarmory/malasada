# syntax=docker/dockerfile:1
ARG GO_VERSION=1.25.6

# Zig runs on the builder's architecture and generates all three loader blobs.
# Testing linux/386 therefore does not require a 32-bit Zig distribution.
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-bookworm AS stage0
ARG BUILDARCH
RUN apt-get update && apt-get install -y --no-install-recommends xz-utils \
  && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "$BUILDARCH" in \
      amd64) zig_arch=x86_64; zig_sha=02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239 ;; \
      arm64) zig_arch=aarch64; zig_sha=958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f ;; \
      *) echo "Unsupported builder architecture: $BUILDARCH" >&2; exit 1 ;; \
    esac; \
    curl --fail --show-error --location --retry 3 \
      "https://ziglang.org/download/0.15.2/zig-${zig_arch}-linux-0.15.2.tar.xz" -o /tmp/zig.tar.xz; \
    echo "$zig_sha  /tmp/zig.tar.xz" | sha256sum --check; \
    mkdir /opt/zig; \
    tar -xJf /tmp/zig.tar.xz --strip-components=1 -C /opt/zig; \
    rm /tmp/zig.tar.xz
ENV PATH="/opt/zig:${PATH}"
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/stage0 ./internal/stage0
RUN go run ./internal/stage0/genstage0 -out ./internal/stage0

FROM golang:${GO_VERSION}-bookworm AS e2e
ARG RUST_VERSION=1.93.0

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    gcc \
    libc6-dev \
  && rm -rf /var/lib/apt/lists/*

# Select the userspace architecture explicitly: a linux/386 container can run
# on an x86_64 kernel, so uname alone is not a sufficient toolchain selector.
ENV CARGO_HOME=/opt/cargo RUSTUP_HOME=/opt/rustup
ENV PATH="/opt/cargo/bin:${PATH}"
RUN set -eu; \
    case "$(dpkg --print-architecture)" in \
      amd64) rust_host=x86_64-unknown-linux-gnu ;; \
      arm64) rust_host=aarch64-unknown-linux-gnu ;; \
      i386) rust_host=i686-unknown-linux-gnu ;; \
      *) echo "Unsupported payload architecture" >&2; exit 1 ;; \
    esac; \
    curl --fail --show-error --location --retry 3 https://sh.rustup.rs -o /tmp/rustup.sh; \
    sh /tmp/rustup.sh -y --profile minimal --default-host "$rust_host" --default-toolchain "$RUST_VERSION"; \
    rm /tmp/rustup.sh

ENV CGO_ENABLED=1
WORKDIR /src
COPY . .
COPY --from=stage0 /src/internal/stage0/stage0_linux_386.bin ./internal/stage0/
COPY --from=stage0 /src/internal/stage0/stage0_linux_amd64.bin ./internal/stage0/
COPY --from=stage0 /src/internal/stage0/stage0_linux_arm64.bin ./internal/stage0/

RUN CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/malasada ./cli
RUN mkdir -p /tmp/e2e \
    && gcc -O2 -Wall -Wextra -Werror -fPIC -shared -o /tmp/e2e/c.so ./testdata/e2e/c/library.c \
    && gcc -O2 -Wall -Wextra -Werror -o /tmp/e2e/runner ./testdata/runner/runner.c
RUN go build -buildmode=c-shared -o /tmp/e2e/go.so ./testdata/e2e/go
RUN cargo build --locked --release --manifest-path ./testdata/e2e/rust/Cargo.toml \
    && cp ./testdata/e2e/rust/target/release/libmalasada_e2e_rust.so /tmp/e2e/rust.so

# CI executes a fresh container every time: network verification must not be
# satisfied by a cached Docker RUN layer.
CMD ["bash", "testdata/e2e/run.sh"]

# Preserve the existing `docker build ... --target test` local interface.
FROM e2e AS test
RUN bash testdata/e2e/run.sh
