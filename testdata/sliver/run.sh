#!/usr/bin/env bash
set -euo pipefail

# Run on the target architecture: the shared object and its runner execute here.
if [[ "$(uname -s)" != Linux ]]; then
  echo "The Sliver end-to-end test requires native Linux." >&2
  exit 1
fi

: "${MALASADA_TEST_ARCH:?Set MALASADA_TEST_ARCH to amd64 or arm64}"
: "${SLIVER_DIR:?Set SLIVER_DIR to a clean Sliver checkout}"
case "$(uname -m)" in
  x86_64) native_arch=amd64 ;;
  aarch64|arm64) native_arch=arm64 ;;
  *) echo "Unsupported Linux architecture: $(uname -m)" >&2; exit 1 ;;
esac
if [[ "$MALASADA_TEST_ARCH" != "$native_arch" ]]; then
  echo "Requested linux/$MALASADA_TEST_ARCH, but this host is linux/$native_arch." >&2
  exit 1
fi
for required_command in go gcc git make; do
  if ! command -v "$required_command" >/dev/null 2>&1; then
    echo "Missing required command: $required_command" >&2
    exit 1
  fi
done

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
sliver_dir=$(cd "$SLIVER_DIR" && pwd)
if [[ ! -f "$sliver_dir/util/cmd/assets/main.go" || ! -f "$sliver_dir/vendor/modules.txt" ]]; then
  echo "SLIVER_DIR must contain a complete Sliver source checkout with vendored dependencies." >&2
  exit 1
fi
if [[ -n "$(git -C "$sliver_dir" status --porcelain --untracked-files=no)" ]]; then
  echo "SLIVER_DIR has modified tracked files; use a clean checkout for reproducible testing." >&2
  exit 1
fi

log_dir=${SLIVER_E2E_LOG_DIR:-"$repo_dir/testdata/sliver/results"}
mkdir -p "$log_dir"
log_dir=$(cd "$log_dir" && pwd)
build_dir=$(mktemp -d "${TMPDIR:-/tmp}/malasada-sliver-e2e.XXXXXX")
trap 'rm -rf "$build_dir"' EXIT

export GOOS=linux GOARCH="$native_arch" CGO_ENABLED=0 GOWORK=off
printf 'Testing malasada with Sliver %s on linux/%s\n' \
  "$(git -C "$sliver_dir" rev-parse HEAD)" "$native_arch"

cd "$repo_dir"
make check-stage0
go build -trimpath -o "$build_dir/malasada" ./cli
gcc -O2 -Wall -Wextra -Werror -o "$build_dir/runner" testdata/runner/runner.c

# Use Sliver's vendored RPC client and its normal server build. The conversion
# under test is performed by the malasada CLI built from this checkout above.
cd "$sliver_dir"
driver_files=("$repo_dir"/testdata/sliver/*.go)
driver_sources=()
for driver_file in "${driver_files[@]}"; do
  if [[ "$driver_file" != *_test.go ]]; then
    driver_sources+=("$driver_file")
  fi
done
go test -count=1 -timeout=2m -buildvcs=false -mod=vendor -trimpath \
  -tags client,go_sqlite "${driver_files[@]}"
go run -buildvcs=false -mod=vendor -trimpath ./util/cmd/assets
go build -buildvcs=false -mod=vendor -trimpath -tags go_sqlite,server \
  -o "$build_dir/sliver-server" ./server
go build -buildvcs=false -mod=vendor -trimpath -tags client,go_sqlite \
  -o "$build_dir/sliver-e2e" "${driver_sources[@]}"

"$build_dir/sliver-e2e" \
  -server "$build_dir/sliver-server" \
  -malasada "$build_dir/malasada" \
  -runner "$build_dir/runner" \
  -arch "$native_arch" \
  -log-dir "$log_dir" \
  "$@"
