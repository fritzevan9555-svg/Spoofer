#!/usr/bin/env bash
# Build Spoofer release binaries for all supported platforms into dist/.
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p dist

VERSION="${VERSION:-dev}"
LDFLAGS="-s -w -X github.com/fritzevan9555-svg/spoofer/internal/cli.Version=${VERSION}"

echo "Building spoofer ${VERSION}..."

GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/spoofer-windows-amd64.exe .
GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/spoofer-windows-arm64.exe .
GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/spoofer-darwin-arm64 .
GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/spoofer-darwin-amd64 .
GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/spoofer-linux-amd64 .
GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/spoofer-linux-arm64 .

echo
ls -lh dist/
echo "Done."