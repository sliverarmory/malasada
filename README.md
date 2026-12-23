# malasada

[Donut](https://github.com/sliverarmory/wasm-donut) for Linux, converts a Linux ELF shared object (`.so`) into a position-independent `.bin` blob that can be executed directly from memory (for example, by copying it into an `mmap`'d region and jumping to it as a function pointer).

This project intentionally avoids `memfd` (`memfd_create`, `execveat` on memfd, etc).

## Supported Platforms

- Linux `amd64`
- Linux `arm64`
- Linux `386`

## Build

Requirements:

- Go 1.25.6+
- Zig 0.15+ (required for `go generate` and cross-architecture unit tests)

Build the CLI:

```bash
make
```

## Quick Start (Local)

Build a hello-world `.so`, convert it to a `.bin`, and run it with the included runner:

```bash
# Build payload .so
go build -buildmode=c-shared -o /tmp/hello.so ./testdata/hello

# Convert .so -> .bin (call the exported symbol "Hello")
./malasada --call-export Hello -o /tmp/hello.bin /tmp/hello.so

# Optional: compress the embedded payload (stage0 will depack before loading)
./malasada --compress --call-export Hello -o /tmp/hello.compressed.bin /tmp/hello.so

# Build the runner (PIC shellcode executor) with zig cc
zig cc -O2 -o /tmp/runner ./testdata/runner/runner.c

# Run it (stage0 hands off to ld-linux; runner will not return)
/tmp/runner /tmp/hello.bin
```

Expected output contains:

```
hello from go
```

## go generate (Prebuild + Embed stage0)

The repo embeds prebuilt `stage0` blobs:

- `internal/stage0/stage0_linux_amd64.bin`
- `internal/stage0/stage0_linux_arm64.bin`
- `internal/stage0/stage0_linux_386.bin`

If you edit `internal/stage0/stage0.c` or `internal/stage0/linker.ld`, regenerate them:

```bash
go generate ./...
```

The CLI always uses the embedded `stage0` blobs (no Zig needed at runtime). To change `stage0`, edit `internal/stage0/stage0.c` and re-run:

```bash
go generate ./...
```

## Docker Test Harness

The [end-to-end workflow](.github/workflows/e2e.yml) runs on every pull request and
push to `main`, and can also be started manually. It tests Linux `amd64`, `arm64`,
and `386`. Each architecture runs the Go unit tests and executes three shared
libraries through the real CLI and in-memory runner, both uncompressed and
compressed: 18 payload executions across the matrix.

- C checks a constructor and basic arithmetic.
- Rust and Go each fetch `https://example.com/` with certificate validation and
  require HTTP 200. Redirects, request errors, and other status codes fail.

Each execution must exit successfully and print its expected success marker.
Crashes, missing output, and timeouts fail the test. Internet access and working
DNS are required for the HTTP checks; outages are reported as test failures.

`testdata/Dockerfile` pins the Go and Rust toolchains, regenerates all stage0 blobs
from source with Zig 0.15.2, and builds native payloads and the C runner. CI uses
native amd64/arm64 runners and an i386 container on amd64 for 32-bit coverage.
The image build is cacheable, but tests run in a fresh container every time.
No local Go, Rust, or Zig installation is needed for these Docker tests.

Examples:

```bash
make docker-test E2E_ARCH=amd64
make docker-test E2E_ARCH=arm64
make docker-test-386

# Equivalent commands (select a matching platform for both):
docker buildx build --load --platform linux/amd64 --target e2e \
  -t malasada-e2e:amd64 -f testdata/Dockerfile .
docker run --rm --platform linux/amd64 -e MALASADA_TEST_ARCH=amd64 malasada-e2e:amd64
```

Cross-architecture local execution requires Docker emulation support (included
in Docker Desktop). The default Docker build target, `test`, also runs the
suite during the build; use the commands above to ensure execution is never
skipped because of Docker's build cache.

## Sliver mTLS End-to-End Test

The separate [Sliver workflow](.github/workflows/sliver-e2e.yml) runs on every
pull request and push to `main`, and can also be started manually. It executes
natively on Linux `amd64` and `arm64` using a pinned Sliver source revision.
Each job regenerates stage0 from source, builds the current malasada CLI, and
starts an isolated Sliver server with listeners bound to loopback.

Sliver generates a session shared library exporting `StartW`. The test converts
that `.so` with the current malasada CLI, executes the resulting uncompressed
blob through the C runner, and requires an mTLS session from that runner with
the expected architecture. It then calls Sliver's `ping` RPC and checks that
the returned nonce matches. A connection timeout, runner crash, or failed ping
fails the job. CI retains only test logs as artifacts.

To run locally on a matching Linux host, install GCC, make, Zig 0.15+, and the Go
version required by Sliver's `go.mod`. Internet access is required to download
Sliver's build assets and Go dependencies. Use a separate, clean Sliver checkout:

```bash
git clone https://github.com/BishopFox/sliver.git .cache/sliver
git -C .cache/sliver checkout 9c722840c7a5c792f0376434d2f2cc01313a9e3d
make stage0
SLIVER_DIR="$PWD/.cache/sliver" MALASADA_TEST_ARCH=amd64 \
  bash testdata/sliver/run.sh
```

Use `MALASADA_TEST_ARCH=arm64` on an arm64 host. The script builds the test driver
against Sliver's vendored dependencies without adding them to malasada's Go
module. Server state, credentials, payloads, and executables use temporary
directories and are removed when the test finishes. Logs default to
`testdata/sliver/results`; override that location with `SLIVER_E2E_LOG_DIR`.
