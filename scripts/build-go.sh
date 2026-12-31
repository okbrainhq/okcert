#!/usr/bin/env bash
# Builds the release binaries and SHA256SUMS.
# Usage: scripts/build-go.sh [OUTPUT_DIR]      (default: dist)
set -euo pipefail
cd "$(dirname "$0")/.."

targets="darwin/arm64 darwin/amd64 linux/arm64 linux/amd64"
out=${1:-dist}
version=$(git describe --tags --always --dirty 2>/dev/null || echo "dev")

# Build aside so a failed build never leaves a mixed set behind.
tmp=$(mktemp -d)
trap 'rm -rf "${tmp:?}"' EXIT
for target in $targets; do
    echo "okcert $version for $target"
    CGO_ENABLED=0 GOOS=${target%/*} GOARCH=${target#*/} \
        go build -trimpath -ldflags "-s -w -X main.version=$version" \
        -o "$tmp/okcert-${target%/*}-${target#*/}" ./cmd/okcert
done
(
    cd "$tmp"
    if command -v sha256sum >/dev/null; then sha256sum okcert-*; else shasum -a 256 okcert-*; fi >SHA256SUMS
)
mkdir -p "$out"
mv -f "$tmp"/okcert-* "$tmp/SHA256SUMS" "$out/"
echo "Wrote $out"
