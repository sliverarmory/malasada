#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || -z "$1" ]]; then
  echo "Usage: $0 DESTINATION (an absent or empty directory)" >&2
  exit 1
fi

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
zig_version=$(cat "$repo_dir/.zig-version")
if [[ ! "$zig_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Invalid Zig version in $repo_dir/.zig-version" >&2
  exit 1
fi

case "$(uname -s)" in
  Linux) zig_os=linux ;;
  Darwin) zig_os=macos ;;
  *) echo "Unsupported Zig host operating system: $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) zig_arch=x86_64 ;;
  aarch64|arm64) zig_arch=aarch64 ;;
  *) echo "Unsupported Zig host architecture: $(uname -m)" >&2; exit 1 ;;
esac

archive="zig-${zig_arch}-${zig_os}-${zig_version}.tar.xz"
expected_sha=$(awk -v archive="$archive" '$2 == archive { print $1 }' "$repo_dir/scripts/zig-sha256.txt")
if [[ ! "$expected_sha" =~ ^[[:xdigit:]]{64}$ ]]; then
  echo "Expected exactly one SHA-256 checksum for $archive in scripts/zig-sha256.txt" >&2
  exit 1
fi

destination=$1
if [[ -e "$destination" && ( ! -d "$destination" || -n "$(ls -A "$destination")" ) ]]; then
  echo "Zig destination must be an absent or empty directory: $destination" >&2
  exit 1
fi

download_dir=$(mktemp -d "${TMPDIR:-/tmp}/malasada-zig.XXXXXX")
trap 'rm -rf "$download_dir"' EXIT
curl --fail --show-error --location --retry 3 \
  "https://ziglang.org/download/${zig_version}/${archive}" \
  -o "$download_dir/$archive"
(
  cd "$download_dir"
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$expected_sha" "$archive" | sha256sum --check
  else
    printf '%s  %s\n' "$expected_sha" "$archive" | shasum -a 256 --check
  fi
)
mkdir -p "$destination"
tar -xJf "$download_dir/$archive" --strip-components=1 -C "$destination"
installed_version=$("$destination/zig" version)
if [[ "$installed_version" != "$zig_version" ]]; then
  echo "Installed Zig version $installed_version does not match pinned $zig_version" >&2
  exit 1
fi
printf 'Installed Zig %s in %s\n' "$installed_version" "$destination"
