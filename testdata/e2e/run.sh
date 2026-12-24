#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

arch=$(go env GOARCH)
if [[ $(go env GOOS) != linux || ! $arch =~ ^(amd64|arm64|386)$ ]]; then
  echo "E2E tests require Linux amd64, arm64, or 386" >&2
  exit 1
fi
if [[ -n ${MALASADA_TEST_ARCH:-} && $arch != "$MALASADA_TEST_ARCH" ]]; then
  echo "Expected linux/$MALASADA_TEST_ARCH, running linux/$arch" >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0

echo "==> Unit tests (linux/$arch)"
if ! go test -count=1 -timeout=10m ./...; then
  failed=1
fi

run_payload() {
  local language=$1 mode=$2 marker=$3
  local blob="$work/$language.$mode.bin"
  local log="$work/$language.$mode.log"
  local flags=() rc
  if [[ $mode == compressed ]]; then
    flags+=(--compress)
  fi

  echo "==> linux/$arch $language $mode"
  # Bound conversion as well as execution; a timeout is always a failure.
  if timeout --kill-after=5s 180s malasada "${flags[@]}" \
      -o "$blob" "/tmp/e2e/$language.so"; then
    :
  else
    rc=$?
    echo "FAIL: $language $mode conversion exited $rc" >&2
    return 1
  fi

  # Capture the exit status before checking output. A success marker followed
  # by a crash, or a successful exit without the marker, must both fail.
  if timeout --kill-after=5s 60s /tmp/e2e/runner "$blob" >"$log" 2>&1; then
    cat "$log"
  else
    rc=$?
    cat "$log"
    echo "FAIL: $language $mode execution exited $rc" >&2
    return 1
  fi
  if ! grep -Fxq "$marker" "$log"; then
    echo "FAIL: $language $mode missing success marker: $marker" >&2
    return 1
  fi
  echo "PASS: linux/$arch $language $mode"
}

for language in c rust go; do
  case $language in
    c) marker=MALASADA_E2E_C_OK ;;
    rust) marker=MALASADA_E2E_RUST_HTTP_200 ;;
    go) marker=MALASADA_E2E_GO_HTTP_200 ;;
  esac
  for mode in uncompressed compressed; do
    if ! run_payload "$language" "$mode" "$marker"; then
      failed=1
    fi
  done
done

if [[ $failed != 0 ]]; then
  echo "FAIL: linux/$arch verification" >&2
  exit 1
fi
echo "PASS: linux/$arch unit tests and all 6 payload checks"
