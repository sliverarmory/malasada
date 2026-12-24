# syntax=docker/dockerfile:1
ARG GO_VERSION=1.25.6
ARG STAGE0_SOURCE=stage0

# Zig runs on the builder's architecture and generates all four loader blobs.
# Testing linux/386 therefore does not require a 32-bit Zig distribution.
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-bookworm AS stage0
RUN apt-get update && apt-get install -y --no-install-recommends xz-utils \
  && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY .zig-version ./
COPY scripts/install-zig.sh scripts/zig-sha256.txt ./scripts/
RUN bash scripts/install-zig.sh /opt/zig
ENV PATH="/opt/zig:${PATH}"
COPY go.mod go.sum ./
COPY internal/stage0 ./internal/stage0
RUN go run ./internal/stage0/genstage0 -out ./internal/stage0 \
  && cd internal/stage0 \
  && sha256sum --binary stage0_linux_386.bin stage0_linux_amd64.bin stage0_linux_arm64.bin stage0_linux_arm.bin > SHA256SUMS

# CI supplies the exact blobs produced by its shared generation job. Requiring
# the manifest prevents accidentally falling back to the committed binaries.
FROM scratch AS stage0-artifact
COPY internal/stage0/stage0_linux_386.bin /src/internal/stage0/
COPY internal/stage0/stage0_linux_amd64.bin /src/internal/stage0/
COPY internal/stage0/stage0_linux_arm64.bin /src/internal/stage0/
COPY internal/stage0/stage0_linux_arm.bin /src/internal/stage0/
COPY internal/stage0/SHA256SUMS /src/internal/stage0/

FROM ${STAGE0_SOURCE} AS stage0-selected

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
COPY --from=stage0-selected /src/internal/stage0/stage0_linux_386.bin ./internal/stage0/
COPY --from=stage0-selected /src/internal/stage0/stage0_linux_amd64.bin ./internal/stage0/
COPY --from=stage0-selected /src/internal/stage0/stage0_linux_arm64.bin ./internal/stage0/
COPY --from=stage0-selected /src/internal/stage0/stage0_linux_arm.bin ./internal/stage0/
COPY --from=stage0-selected /src/internal/stage0/SHA256SUMS ./internal/stage0/
RUN cd internal/stage0 && sha256sum --check SHA256SUMS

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
