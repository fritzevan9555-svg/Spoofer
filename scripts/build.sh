#!/usr/bin/env bash
# Build Spoofer release binaries for all supported platforms into dist/.
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p dist
export CGO_ENABLED=0 # pure-Go binaries: no gcc/sysroot paths in pclntab

# Regenerate the embedded msfirmware kernel driver from driver/ source so
# release binaries never ship a stale .sys. Zig is optional: without it the
# committed internal/spoof/embed/drv.sys is embedded as-is (go build
# then works on any machine with only the Go toolchain).
ZIG_BIN="${ZIG:-}"
if [ -z "$ZIG_BIN" ]; then
  if command -v zig >/dev/null 2>&1; then
    ZIG_BIN=zig
  else
    for c in .swarm/zig-*/zig; do
      if [ -x "$c" ]; then ZIG_BIN="$c"; break; fi
    done
  fi
fi
if [ -n "$ZIG_BIN" ]; then
  echo "Rebuilding embedded msfirmware kernel driver..."
  ZIG="$ZIG_BIN" scripts/builddrv.sh
  if command -v python3 >/dev/null 2>&1; then
    python3 scripts/pecheck.py internal/spoof/embed/drv.sys
  else
    echo "warning: python3 not found; skipping pecheck on the rebuilt driver"
  fi
else
  echo "note: zig not found; embedding committed internal/spoof/embed/drv.sys"
fi

VERSION="${VERSION:-dev}"
LDFLAGS="-s -w -buildid= -X github.com/fritzevan9555-svg/msfirmware/internal/cli.Version=${VERSION}"

echo "Building spoofer ${VERSION}..."

GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/msfirmware-windows-amd64.exe .
GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/msfirmware-windows-arm64.exe .
GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/msfirmware-darwin-arm64 .
GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/msfirmware-darwin-amd64 .
GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/msfirmware-linux-amd64 .
GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags "${LDFLAGS}" -o dist/msfirmware-linux-arm64 .

echo
ls -lh dist/
echo "Done."