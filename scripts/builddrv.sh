#!/usr/bin/env bash
# Build the production msfirmware kernel driver with the zig-cc-only
# toolchain proven against real Windows (CI) and ReactOS loader semantics.
# Output goes to internal/spoof/embed/ (go:embed target for the .exe) unless a
# directory is given as $1.
#
#   ZIG=/path/to/zig GO=/path/to/go scripts/builddrv.sh [outdir]
#
# Pipeline (each step verified):
#   1. ntstub.dll  — link-time stubs for every WDK API the driver calls
#                    (-fno-builtin is REQUIRED for the stub to link).
#   2. spoofdrv.obj + storageflt.obj + hypervisor.obj — driver compile.
#      hypervisor.c is built SSE-free (the VMX exit handler must not touch
#      guest XMM state) and without stack-protector/calls in the handler.
#   3. shared link — entry = DriverEntry (what the kernel loader calls;
#                    exports are only a manual-mapper hedge).
#   4. fiximport   — rename the import descriptor ntoskrnl.dll -> ntoskrnl.exe
#                    (ReactOS sysldr.c matches BaseDllName case-insensitively
#                    INCLUDING the extension; zig links the stub as .dll).
set -euo pipefail
cd "$(dirname "$0")/.."

ZIG="${ZIG:-}"
if [ -z "$ZIG" ]; then
  if command -v zig >/dev/null 2>&1; then
    ZIG=zig
  else
    for c in .swarm/zig-*/zig; do
      if [ -x "$c" ]; then ZIG="$c"; break; fi
    done
  fi
fi
[ -n "$ZIG" ] || { echo "builddrv: zig not found; set ZIG=/path/to/zig" >&2; exit 1; }

GO="${GO:-}"
if [ -z "$GO" ]; then
  if command -v go >/dev/null 2>&1; then
    GO=go
  elif [ -x "$HOME/tools/go/bin/go" ]; then
    GO="$HOME/tools/go/bin/go"
  else
    echo "builddrv: go not found; set GO=/path/to/go" >&2; exit 1
  fi
fi

OUT="${1:-internal/spoof/embed}"
mkdir -p out "$OUT"

"$ZIG" cc -target x86_64-windows-gnu -shared -nostdlib -fno-builtin \
  '-Wl,--entry=DummyEntryPoint' driver/ntstub.c -o out/ntoskrnl.dll

# Random pool tags per build so crash-dump tag strings aren't a fingerprint.
TAG1=$((RANDOM * 65536 + RANDOM))
TAG2=$((RANDOM * 65536 + RANDOM))
TAG3=$((RANDOM * 65536 + RANDOM))
TAG4=$((RANDOM * 65536 + RANDOM))
"$ZIG" cc -target x86_64-windows-gnu -c driver/spoofdrv.c -o out/spoofdrv.obj \
  -Wall -Wextra -O2 -fno-stack-clash-protection -D SPOOF_DRIVER_TAG=0x${TAG1}u
"$ZIG" cc -target x86_64-windows-gnu -c driver/storageflt.c -o out/storageflt.obj \
  -Wall -Wextra -O2 -fno-stack-clash-protection -D SPOOF_IO_TAG=0x${TAG2}u -D SPOOF_PLAN_TAG=0x${TAG3}u
"$ZIG" cc -target x86_64-windows-gnu -c driver/hypervisor.c -o out/hypervisor.obj \
  -Wall -Wextra -O2 -fno-stack-clash-protection -mno-sse -mno-sse2 -mno-mmx -fno-stack-protector -D HV_TAG=0x${TAG4}u
"$ZIG" cc -target x86_64-windows-gnu -c driver/acpi.c -o out/acpi.obj \
  -Wall -Wextra -O2 -fno-stack-clash-protection -D SPOOF_ACPI_TAG=0x${TAG4}u
"$ZIG" cc -target x86_64-windows-gnu -c driver/monitorflt.c -o out/monitorflt.obj \
  -Wall -Wextra -O2 -fno-stack-clash-protection -D SPOOF_MON_TAG=0x${TAG4}u

"$ZIG" cc -target x86_64-windows-gnu -shared -nostdlib \
  '-Wl,--entry=DriverEntry' out/spoofdrv.obj out/storageflt.obj out/hypervisor.obj out/acpi.obj out/monitorflt.obj out/ntoskrnl.dll -o out/msfirmware.sys

"$GO" run ./cmd/fiximport -in out/msfirmware.sys -rename ntoskrnl.dll=ntoskrnl.exe -rename msfirmware.sys=drv0000000.sys -zerobuildtime -stripdebug

cp out/msfirmware.sys "$OUT/drv.sys"
rm -f "$OUT/mssmbios.sys" "$OUT/SpooferSmbios.sys"
echo "builddrv: built $OUT/drv.sys ($(wc -c < "$OUT/drv.sys") bytes)"
