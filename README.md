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

> **Windows:** applying writes to `HKLM` and needs admin — Spoofer asks for it automatically (UAC) and relaunches itself elevated, so a plain double-click works.

## Quick start

**Double-click `spoofer.exe`. That's it.**

Windows will ask for admin rights once (UAC) — spoofing writes to `HKLM` and boot sectors, so it needs elevation; Spoofer relaunches itself elevated automatically. Then it scans your hardware, generates a one-of-a-kind identity, applies it everywhere it can reach — registry, boot sectors, and the SMBIOS firmware tables through its kernel driver — and prints the new identity.

**The spoof is permanent.** It survives reboots, needs no maintenance, and running the exe again just reports what's already applied. Reboot once after the first run so kernel-level drivers (anti-cheat included) pick up the new identity.

Prefer a terminal? Running `spoofer.exe` with no arguments does exactly the same thing. Or go step by step:

```
# Inventory the real hardware
spoofer.exe scan

# Generate a random gaming-rig identity and preview it
spoofer.exe spoof --random --style gaming

# Apply it to the system (registry + env broadcast on Windows)
spoofer.exe spoof --random --style gaming --apply

# Confirm the spoof stuck (re-run after a reboot to check persistence)
spoofer.exe verify

# See what's currently spoofed
spoofer.exe status
spoofer.exe info
```

You never *need* to undo anything — but if you ever want a different identity, `spoofer.exe restore` puts every original value back, and the next run generates a fresh one.

## Commands

| Command | Description |
|---|---|
| `auto` | One-shot: scan → random identity → apply (what double-clicking runs) |
| `scan` | Inventory the real hardware (`-json` for machine-readable output) |
| `spoof` | Generate (`--random`) or load (`--file`) a profile; `--apply` to commit |
| `restore` | Put every original value back (only needed to change identity later) |
| `status` | Show the currently applied profile |
| `verify` | Read spoofed values back from registry/boot sectors and confirm they match the profile |
| `info` | Show the active report (real or spoofed) |
| `sensors` | Sensor readings; jittered live values when a spoof is active (`--live`) |
| `serve` | Local web dashboard + JSON API at `http://127.0.0.1:8765` |
| `env` | Print `SPOOF_*` environment exports (non-Windows) |
| `version` | Version info |

Running `spoofer.exe` with **no arguments** spoofs the machine once, permanently (double-clicking the exe counts — it self-elevates via UAC; if already spoofed it just reports the existing profile). Piped/scripted runs get the usage text. `apply`/`restore`/`auto` need admin on Windows and say so with guidance if not elevated (exit code 3); `scan`, `status`, `info` and `verify` work without it.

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
-no-smbios         skip the kernel-driver SMBIOS patches (registry-only mode)
```

## What gets spoofed

- **CPU** — model, vendor, cores/threads, clocks, cache, features
- **GPU** — name, vendor, VRAM, driver version, clocks, video-BIOS version, plus the persistent per-adapter `Control\Video` cache
- **RAM** — total, type, speed, per-module details
- **NPU** — presence, name, TOPS
- **Storage** — drive model, serial, firmware, capacity, media type, SMART health, NTFS/FAT/exFAT **volume serials** (boot-sector patches, so `GetVolumeInformationW` reports the new value; exFAT boot-region checksums recomputed), the mount manager's **volume database** (`HKLM\SYSTEM\MountedDevices`: volume-GUID links renamed, MBR disk signatures and GPT partition GUIDs patched in the registry *and* on disk), and the on-disk **GPT tables** (disk GUID + every partition GUID, primary and backup copies, CRC32s recomputed)
- **Motherboard / BIOS / TPM** — vendor, model, versions, serials, Secure Boot
- **Firmware (SMBIOS)** — system UUID, system/board/chassis serials and SKU, manufacturer/product strings, BIOS vendor/version, processor identity (manufacturer, version, serial, part number, core/thread counts) and per-DIMM memory identity (manufacturer, serial, part number), patched into the live SMBIOS tables by the optional [kernel driver](#optional-smbios-kernel-driver) so WMI, `GetSystemFirmwareTable` and anti-cheat firmware reads all agree
- **PCIe** — device list with vendor/class
- **Power** — PSU wattage/efficiency, rails, fans, battery
- **Network** — adapter names, MAC addresses, link status
- **Displays / Audio / Webcams** — names, resolutions, device types
- **USB / Peripherals** — device names, VID/PID
- **Identifiers** — Machine GUID, computer name, hardware UUID, installation/upgrade IDs
- **Sensors** — temperatures/fans/battery with simulated jitter when spoofed
- **Health** — uptime, boot count, error counters

## How it works

- **Windows:** values are written to the registry (e.g. `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString`, `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, device-class keys) and `WM_SETTINGCHANGE` is broadcast so apps pick up changes. Every original value is backed up to `~/.spoofer/state.json` before being touched. On top of the registry, an optional [kernel driver](#optional-smbios-kernel-driver) patches the SMBIOS firmware tables in memory so firmware readers see the spoof too.
- **macOS / Linux:** spoofed values are exported as `SPOOF_*` environment variables via `~/.spoofer/env.sh` (source it in your shell, or use `spoofer env`).
- **Restore** replays the backups recorded in the state file, including deletions.

State directory: `~/.spoofer` (override with `SPOOFER_STATE_DIR`).

Applies are **warning-tolerant**: a locked key or unreadable boot sector produces a warning, not an abort — everything else still applies and is listed at the end of the run.

## Kernel anti-cheat (Riot Vanguard)

Vanguard's kernel driver fingerprints the machine when it loads **at boot**, so registry keys that survive reboots matter. Spoofer writes the ones kernel anti-cheats read:

| Target | Why |
|---|---|
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProductId` | Setup enumeration fingerprint; user value honored (≥3 dashes), otherwise a deterministic `NNNNN-OEM-NNNNN-NNNNN` derived from the profile |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate` | Machine-age plausibility (DWORD epoch) |
| `...\CurrentVersion\DigitalProductId` / `DigitalProductId4` | 164-byte install fingerprint: embedded product key re-encoded from the profile, plus DPID v4 hash-refreshed for consistency |
| `HKLM\SOFTWARE\Microsoft\Cryptography\RNG\Seed` | 128-byte kernel RNG seed; identical seeds across "different" machines are a tell |
| `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | The single most-correlated identifier on Windows |
| `...\CurrentVersion\SoftwareProtectionPlatform` identifiers | SQM Client MachineId, HwProfileGuid |
| `...\CurrentVersion\WindowsUpdate` | PingId, AccountDomainSid |
| `...\Services\Tcpip\Parameters` (+ `Tcpip6\Parameters`) | Hostname, NV Hostname, NodeId (MAC), DHCPv6 DUID (DUID-LLT built from the spoofed MAC) |
| `HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation\*` | Manufacturer, hardware ID, SKU, family (read via SetupAPI) |
| Display-class `DriverVersion` | Cross-checked against the enumerated adapter |
| `...\CurrentControlSet\Control\Video\{guid}\0000` | Per-adapter identity (DriverDesc, VideoBIOS, driver version/date); a spoofed display class key next to a real-named cache is a half-spoofed tell |
| `...\CurrentControlSet\Enum\{USB,USBSTOR,SCSI}\...\FriendlyName` | Device-instance names read by Device Manager, `Win32_PnPEntity` and the setup API; USB joined by VID/PID, disks by verified model, so a rename never guesses |
| Volume serials (boot sector) | `Win32_LogicalDisk.VolumeSerialNumber` fingerprint |
| `HKLM\SYSTEM\MountedDevices` + on-disk MBR signatures | Volume-GUID symbolic links and per-volume unique ids (MBR disk signature + partition offset, or GPT partition GUID); a stable disk/volume fingerprint that boot-time anti-cheat and disk tools read. Volume-GUID links are renamed (survives reboot via blob matching) and MBR signatures are patched on disk too, or the next reboot reverts them |
| On-disk GPT tables (partition + disk GUIDs) | Every GPT disk's partition-entry GUIDs and its disk GUID are rewritten on disk — primary *and* backup tables, both header copies, both CRC32s recomputed — and the `MountedDevices` 24-byte blobs are patched to the very same GUIDs in lockstep. partmgr rebuilds a GPT volume's unique id from the table at every boot and the mount manager matches by blob, so disk and registry must move together or the volume is treated as new |
| SMBIOS tables in memory (optional kernel driver) | Type 1 system UUID/serial/SKU/manufacturer/product, Type 2 baseboard serial/mfr/product, Type 3 chassis serial/mfr, Type 4 processor identity (mfr, serial, part number, core/thread counts), Type 17 per-DIMM memory identity, Type 0 BIOS vendor/version — patched live and re-applied at boot from a plan stored in the service key, *before* anti-cheat drivers load, so `GetSystemFirmwareTable`, WMI and direct firmware readers all report the spoofed identity (see [below](#optional-smbios-kernel-driver)) |

`HKLM\HARDWARE` is volatile (rebuilt at every boot); everything above lives under `SOFTWARE` / `CurrentControlSet`, so it persists — exactly when Vanguard reads it.

**To use against Vanguard:**

1. Run the exe (double-click, or `spoofer.exe auto`) — it self-elevates and applies everything
2. **Reboot** — anti-cheat drivers only read these values when they load. (The optional SMBIOS driver applies even earlier: from its own DriverEntry, at boot.)
3. `spoofer.exe verify` after the reboot to confirm every value persisted. Want a different identity? `spoofer.exe restore` + run the exe again.

**Limits (be honest):** values read straight from firmware can't all be changed from user mode — with the optional [kernel driver](#optional-smbios-kernel-driver) enabled, SMBIOS *table* readers (WMI, `GetSystemFirmwareTable`, anti-cheat firmware scans) report the spoof; without it, or for paths that bypass the tables, CPUID microcode features, the TPM's NV storage, and hardware serials fetched via passthrough IOCTLs (e.g. NVMe Identify) still report the real thing. Anti-cheats that mix registry, WMI, and firmware reads will see consistent spoofed data everywhere except those raw-firmware paths.

## Optional SMBIOS kernel driver

Registry writes cover everything Windows *caches*, but the SMBIOS firmware tables themselves — what `GetSystemFirmwareTable('RSMB')`, WMI's `Win32_BIOS`/`Win32_BaseBoard`/`Win32_ComputerSystemProduct`, and most anti-cheat firmware scans read — live in physical memory below 4GB and were unspoofable from user mode. Spoofer now ships an optional kernel driver that closes that gap:

- **What it does.** Patches the SMBIOS tables in memory: Type 1 (system UUID, serial, SKU, manufacturer, product, family), Type 2 (baseboard serial, manufacturer, product, version), Type 3 (chassis serial, manufacturer, version, asset tag), Type 4 (processor manufacturer, version, serial, part number, core/thread counts — including the SMBIOS 3.0 extended count words), Type 17 (per-DIMM manufacturer, serial, asset tag, part number; unpopulated slots are left alone), Type 0 (BIOS vendor, version). Every string patch is length-checked against its slot; over-long replacements are skipped with a warning, never truncated mid-string.
- **How it installs.** On apply, the exe writes `mssmbios.sys` to `%SystemRoot%\System32\drivers\`, creates the `mssmbios` service (boot-start, low tag — it loads before anti-cheat drivers), signs it with a self-signed code-signing certificate created on the fly, and starts it. The patch plan is stored as a `REG_BINARY` value in the service key so the driver **re-applies it at every boot from DriverEntry** — before Vanguard or anything else reads firmware identity.
- **Why `mssmbios`.** Boot-time surfaces are what kernel anti-cheats enumerate, so nothing installed says "Spoofer": the service, driver file, device symlink and even the driver's debug strings use `mssmbios` — the name Windows itself uses internally for its System Management BIOS component (the `MSSmBios_*` GUIDs in the DDK), claimed by no stock service.
- **Verify & restore.** `spoofer verify` reads every patched value back through the driver and checks the boot plan; `spoofer restore` reverts the live tables, deletes the boot plan, stops and removes the service and the driver file — a full clean, and re-apply reinstalls cheaply. Restore is never gated on driver state.
- **Opt out.** `-no-smbios` on `auto`/`spoof` runs registry-only (the exe keeps working standalone; the driver is purely additive).
- **Requires** admin (driver install) — the exe self-elevates automatically when you run it without one.

## Windows version compatibility

The Windows backend uses only long-stable Win32 APIs — the registry (`golang.org/x/sys/windows/registry`), `SendMessageTimeoutW`, `CreateFileW`/`ReadFile`/`WriteFile` for boot-sector patching, `GetVolumeInformationW`, and WMI over OLE (`WmiMonitorID` via `go-ole` directly, because struct binding panics on some VM/RDP providers). No version-gated APIs are used:

- **Windows 10** (all supported builds) and **Windows 11**, x64 and ARM64.
- Volume-serial patching works for NTFS, FAT32, FAT12/16 and exFAT. exFAT (serial at boot-sector offset 0x64, layout and checksum verified against the Linux kernel's `fs/exfat` and relan/exfat) additionally gets its 12-sector boot-region checksum recomputed on every patch, so Windows never rejects the volume for a stale checksum.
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

The dashboard is a single self-contained page (no external assets, works offline):

- **Spoofed / Real toggle** — switch every card between the spoofed and unspoofed view; in Spoofed mode each field that differs from real hardware is marked with an amber dot and a tooltip showing the real value, plus a running "N fields differ" counter, so a spoof can be verified at a glance.
- **Live sensor charts** — canvas streaming sparklines for temperatures, power draw and fan speeds with OK/HIGH/CRIT threshold tags, trend arrows and a pause control.
- **Health overview** — per-component health bars, lifespan estimates and error counts.
- **Accessible dark theme** — keyboard navigable, visible focus, `prefers-reduced-motion` support, status conveyed by text + icons (never color alone), responsive from 375px phones to desktop.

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

## Honest limitations

Spoofer changes everything a write can change — but some surfaces are regenerated by Windows itself:

- **Physical WMI attributes.** `Win32_Processor`, `Win32_VideoController` etc. are computed live from hardware at query time, so they keep reporting real values unless the provider is patched. The *persisted* surfaces above (identifiers, device classes, DPID, fingerprints) are what kernel anti-cheat reads at boot.
- **PnP Enum instance paths.** The volatile `HKLM\HARDWARE` device tree is rebuilt every boot from the persistent `Enum` tree, whose `FriendlyName` values Spoofer rewrites (USB by VID/PID, disks by verified model) so Device Manager and `Win32_PnPEntity` names match the spoofed report. The instance *paths* themselves — which embed the real serial / port identity — are not rewritten: that would mean moving `Enum` keys in lockstep with their `Control` subkeys, deliberately left out as risky.
- **CPU identity reverts at reboot.** The kernel rebuilds `HKLM\HARDWARE\...\CentralProcessor` from CPUID every boot — it has no persistent counterpart (the BIOS subtree does, via `SystemInformation`). The spoofed CPU name lives there until the next reboot; `verify` detects a reboot and downgrades those checks to informational skips instead of false failures. Kernel anti-cheats read CPUID directly anyway, so nothing persistent is lost.
- **Raw firmware paths.** The optional kernel driver covers SMBIOS *table* readers, but paths that bypass the tables still report the real thing: CPUID microcode features, TPM NV storage, and hardware serials fetched via passthrough IOCTLs (e.g. NVMe Identify). Without the driver (`-no-smbios`), SMBIOS table reads also stay real.
- **The driver is discoverable.** `mssmbios` is named to pass a boot-time enumeration glance, but a deep auditor will find it: a boot-start service in `System32\drivers\` whose Authenticode signature traces to a locally-created "Spoofer Driver Signing" certificate, plus a `PatchPlan` value in its service key. That is the deliberate trade for firmware-table coverage — opt out with `-no-smbios` if you'd rather have zero installed artifacts.
- **RegisterProducts.** The per-product install records under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\RegisterProducts` — an install-history fingerprint some setup APIs and anti-cheats read — are not yet spoofed. No authoritative, reachable spec for the blob layout could be pinned down (ReactOS ships no `spsvc`, ShowKeyPlus only publishes releases, and code search tokenizes the camelCase term poorly), so rather than guess the format it is documented as a remaining surface.
- **Volume serials reach API readers after a reboot.** The boot sector is patched immediately (and `spoofer verify` reads it back directly), but mounted-volume APIs like `GetVolumeInformationW` and `Win32_LogicalDisk` keep reporting the serial cached at mount time until the volume is remounted or the machine restarts.

Everything Spoofer writes is read back by `spoofer verify`, so you always know exactly which surface is live.

## Building from source

Requires Go 1.26+.

```
go build -o spoofer .          # native binary
./scripts/build.sh             # all platforms into dist/
go test ./...                  # run tests
```

Version stamping:

```
VERSION=1.6.0 ./scripts/build.sh   # stamps the version into all release binaries
# or manually:
go build -ldflags "-X github.com/fritzevan9555-svg/spoofer/internal/cli.Version=1.6.0" -o spoofer .
```

## License

MIT