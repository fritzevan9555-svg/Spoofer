# Spoofer

Universal hardware spoofer — inventory and spoof **every piece of hardware** on your machine from a single executable.

Spoofer covers CPU, GPU, RAM, NPU, storage, motherboard/BIOS/TPM, PCIe, PSU/fans/battery, network adapters, monitors, audio devices, webcams, USB/peripherals, machine identifiers, sensors, and system health. It can generate a fully random, internally-consistent fake identity, or apply a hand-written JSON profile, then persist the original values so `restore` puts everything back.

## Downloads

Grab the latest release for your platform from the [Releases](../../releases) page, or build from source (below).

| Platform | Binary |
|---|---|
| Windows 10/11 (x64) | `spoofer-windows-amd64.exe` |
| Windows ARM64 | `spoofer-windows-arm64.exe` |
| macOS (Apple Silicon) | `spoofer-darwin-arm64` |
| macOS (Intel) | `spoofer-darwin-amd64` |
| Linux (x64/ARM64) | `spoofer-linux-amd64` / `spoofer-linux-arm64` |

> **Windows:** run from an **elevated** terminal (Run as administrator) when applying — registry writes to `HKLM` require admin.

## Quick start

```
# Inventory the real hardware
spoofer.exe scan

# Generate a random gaming-rig identity and preview it
spoofer.exe spoof --random --style gaming

# Apply it to the system (registry + env broadcast on Windows)
spoofer.exe spoof --random --style gaming --apply

# See what's currently spoofed
spoofer.exe status
spoofer.exe info

# Put everything back
spoofer.exe restore
```

## Commands

| Command | Description |
|---|---|
| `scan` | Inventory the real hardware (`-json` for machine-readable output) |
| `spoof` | Generate (`--random`) or load (`--file`) a profile; `--apply` to commit |
| `restore` | Revert all spoofing using saved backups |
| `status` | Show the currently applied profile |
| `info` | Show the active report (real or spoofed) |
| `sensors` | Sensor readings; jittered live values when a spoof is active (`--live`) |
| `serve` | Local web dashboard + JSON API at `http://127.0.0.1:8765` |
| `env` | Print `SPOOF_*` environment exports (non-Windows) |
| `version` | Version info |

### Spoof flags

```
-random            generate a random profile
-file <path>       load a profile JSON file (see profiles/ for samples)
-apply             apply to the system; default is preview-only
-dry-run           show changes without applying
-save <path>       save the resulting profile to disk
-style <name>      gaming | workstation | budget | server | laptop | home-lab
-seed <n>          deterministic generation (0 = random)
-name <name>       override profile name
```

## What gets spoofed

- **CPU** — model, vendor, cores/threads, clocks, cache, features
- **GPU** — name, vendor, VRAM, driver version, clocks
- **RAM** — total, type, speed, per-module details
- **NPU** — presence, name, TOPS
- **Storage** — drive model, serial, firmware, capacity, media type, SMART health, and NTFS/FAT **volume serials** (boot-sector patches, so `GetVolumeInformationW` reports the new value)
- **Motherboard / BIOS / TPM** — vendor, model, versions, serials, Secure Boot
- **PCIe** — device list with vendor/class
- **Power** — PSU wattage/efficiency, rails, fans, battery
- **Network** — adapter names, MAC addresses, link status
- **Displays / Audio / Webcams** — names, resolutions, device types
- **USB / Peripherals** — device names, VID/PID
- **Identifiers** — Machine GUID, computer name, hardware UUID, installation/upgrade IDs
- **Sensors** — temperatures/fans/battery with simulated jitter when spoofed
- **Health** — uptime, boot count, error counters

## How it works

- **Windows:** values are written to the registry (e.g. `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString`, `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, device-class keys) and `WM_SETTINGCHANGE` is broadcast so apps pick up changes. Every original value is backed up to `~/.spoofer/state.json` before being touched.
- **macOS / Linux:** spoofed values are exported as `SPOOF_*` environment variables via `~/.spoofer/env.sh` (source it in your shell, or use `spoofer env`).
- **Restore** replays the backups recorded in the state file, including deletions.

State directory: `~/.spoofer` (override with `SPOOFER_STATE_DIR`).

Applies are **warning-tolerant**: a locked key or unreadable boot sector produces a warning, not an abort — everything else still applies and is listed at the end of the run.

## Kernel anti-cheat (Riot Vanguard)

Vanguard's kernel driver fingerprints the machine when it loads **at boot**, so registry keys that survive reboots matter. Spoofer writes the ones kernel anti-cheats read:

| Target | Why |
|---|---|
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductId` | Setup enumeration fingerprint |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate` | Machine-age plausibility (DWORD epoch) |
| `HKLM\SOFTWARE\Microsoft\Cryptography\RNG\Seed` | 128-byte kernel RNG seed; identical seeds across "different" machines are a tell |
| `HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation\*` | Manufacturer, hardware ID, SKU, family (read via SetupAPI) |
| Display-class `DriverVersion` | Cross-checked against the enumerated adapter |
| Volume serials (boot sector) | `Win32_LogicalDisk.VolumeSerialNumber` fingerprint |

`HKLM\HARDWARE` is volatile (rebuilt at every boot); everything above lives under `SOFTWARE` / `CurrentControlSet`, so it persists — exactly when Vanguard reads it.

**To use against Vanguard:**

1. Apply from an **elevated** terminal: `spoofer.exe spoof --random --apply`
2. **Reboot** — the driver only re-reads these values when it loads.
3. `spoofer.exe restore` + another reboot to put everything back.

**Limits (be honest):** values read straight from firmware can't be changed from user mode — SMBIOS strings pulled directly from flash, CPUID microcode features, the TPM's NV storage, and hardware serials fetched via passthrough IOCTLs (e.g. NVMe Identify) still report the real thing. Anti-cheats that mix registry, WMI, and firmware reads will see consistent spoofed data everywhere except those raw-firmware paths.

## Windows version compatibility

The Windows backend uses only long-stable Win32 APIs — the registry (`golang.org/x/sys/windows/registry`), `SendMessageTimeoutW`, `CreateFileW`/`ReadFile`/`WriteFile` for boot-sector patching, `GetVolumeInformationW`, and WMI over OLE (`WmiMonitorID` via `go-ole` directly, because struct binding panics on some VM/RDP providers). No version-gated APIs are used:

- **Windows 10** (all supported builds) and **Windows 11**, x64 and ARM64.
- Volume-serial patching works for NTFS, FAT32 and FAT12/16; exFAT keeps its serial in a directory entry and is skipped.
- Boot-sector layouts verified against the ReactOS NTFS/fastfat drivers and Wine's `kernelbase` (all little-endian, reported verbatim — no half-swapping).

## Web dashboard

```
spoofer.exe serve
```

Opens `http://127.0.0.1:8765` with:
- `GET /` — live dashboard
- `GET /api/report` — full hardware report (spoofed or real)
- `GET /api/real` — unspoofed hardware
- `GET /api/sensors` — current sensor readings
- `GET /api/status` — applied-profile status

## Profile format

Profiles are JSON with partial hardware sections — only the fields you set are overridden:

```json
{
  "name": "my-identity",
  "enabled": true,
  "cpu":  { "model": "Intel Core i9-14900K", "vendor": "GenuineIntel" },
  "gpu":  { "name": "NVIDIA GeForce RTX 4090", "memoryMB": 24576 },
  "ram":  { "totalGB": 64, "type": "DDR5" }
}
```

Sample profiles live in [`profiles/`](profiles/). Generate one with:

```
spoofer.exe spoof --random --style server --save my-profile.json
```

## Building from source

Requires Go 1.26+.

```
go build -o spoofer .          # native binary
./scripts/build.sh             # all platforms into dist/
go test ./...                  # run tests
```

Version stamping:

```
go build -ldflags "-X github.com/fritzevan9555-svg/spoofer/internal/cli.Version=1.1.0" -o spoofer .
```

## License

MIT