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

Windows will ask for admin rights once (UAC) — spoofing writes to `HKLM` and boot sectors, so it needs elevation; Spoofer relaunches itself elevated automatically. Then it scans your hardware, generates a one-of-a-kind identity, applies it everywhere it can reach — registry, boot sectors, monitor EDID, and the firmware/SMBIOS/storage/CPU identity through its kernel driver — and prints the new identity.

**The spoof is permanent.** It survives reboots, needs no maintenance, and running the exe again just reports what's already applied. Reboot once after the first run so kernel-level drivers (anti-cheat included) pick up the new identity — the storage filter attaches to the disk stacks at boot.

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
-no-smbios         skip the kernel-driver patches (registry-only mode)
```

## What gets spoofed

- **CPU** — model, vendor, cores/threads, clocks, cache, features, serial/lot; the boot-start driver re-applies the spoofed CPU registry values at every boot and SMBIOS Type 4 (manufacturer, version, speeds, core/thread counts, serial, asset tag, part number) is patched in memory. *(CPUID is intercepted by the driver's VMX shim; `auto` keeps the real CPU model/cores so CPUID, SMBIOS and WMI agree.)*
- **GPU** — name, vendor, VRAM, driver version, clocks, video-BIOS version, the persistent per-adapter `Control\Video` cache, and the `Enum\PCI` adapter FriendlyName
- **RAM** — total, type, speed, per-module details, plus per-DIMM SMBIOS Type 17 identity (manufacturer, serial, asset tag, part number)
- **NPU** — presence, name, TOPS
- **Storage** — drive model, serial, firmware, capacity, media type, SMART health reported through **every storage read path**: `STORAGE_DEVICE_DESCRIPTOR` (`Win32_DiskDrive.SerialNumber` / `Get-PhysicalDisk` / `wmic`), SCSI INQUIRY + VPD 0x80 serial, ATA IDENTIFY (pass-through and `SMART_RCV_DRIVE_DATA`), NVMe Identify Controller data, and the PnP instance-id serial (`USBSTOR\...\<serial>&0`, `DeviceSerialNumber`); plus NTFS/FAT/exFAT **volume serials** (boot-sector patches, so `GetVolumeInformationW` reports the new value; exFAT boot-region checksums recomputed), the mount manager's **volume database** (`HKLM\SYSTEM\MountedDevices`: volume-GUID links renamed, MBR disk signatures and GPT partition GUIDs patched in the registry *and* on disk), and the on-disk **GPT tables** (disk GUID + every partition GUID, primary and backup copies, CRC32s recomputed)
- **Motherboard / BIOS / Chassis / TPM** — vendor, model, versions, serials, asset tags, Secure Boot registry mirror; SMBIOS Types 0/1/2/3/4/17 patched in memory
- **Firmware (SMBIOS)** — system UUID, system/chassis/board/CPU/DIMM serials, SKU, asset tags, manufacturer/product strings and BIOS vendor/version, patched into the live SMBIOS tables by the boot-start [kernel driver](#kernel-driver-msfirmware) so WMI, `GetSystemFirmwareTable` and anti-cheat firmware reads all agree
- **PCIe** — device list with vendor/class (GPU `Enum\PCI` FriendlyName rewritten; raw PCI config IDs patched by the driver's PCI-config plan)
- **Power** — PSU wattage/efficiency, rails, fans, battery
- **Network** — adapter names, MAC addresses (registry `NetworkAddress`/NodeId/DUID), link status; the burned-in permanent MAC read via NDIS OID is not changed
- **Displays / Audio / Webcams** — names, resolutions, device types; monitor **EDID** base blocks rewritten under `Enum\DISPLAY` (manufacturer PNP id, product code, numeric + 0xFF serial descriptor, 0xFC name, checksum valid) so `WmiMonitorID` and EDID readers see the spoofed monitor
- **USB / Peripherals** — device names, VID/PID (non-disk USB serial descriptors rewritten by the driver's USB filter)
- **Identifiers** — Machine GUID, computer name, hardware UUID, installation/upgrade IDs, Secure Boot state mirror
- **Sensors** — temperatures/fans/battery with simulated jitter when spoofed
- **Health** — uptime, boot count, error counters

## How it works

- **Windows:** values are written to the registry (e.g. `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString`, `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, device-class keys) and `WM_SETTINGCHANGE` is broadcast so apps pick up changes. Every original value is backed up to `~/.msfirmware/state.json` (XOR-obfuscated) before being touched. On top of the registry, the boot-start **msfirmware** kernel driver patches the SMBIOS firmware tables in memory (Types 0/1/2/3/4/17), re-applies the CPU registry values at boot, and attaches as a DiskDrive class upper filter that rewrites the drive identity every storage read path returns (serial/model/firmware + PnP instance serial).
- **macOS / Linux:** spoofed values are exported as `SPOOF_*` environment variables via `~/.spoofer/env.sh` (source it in your shell, or use `spoofer env`).
- **Restore** replays the backups recorded in the state file, including deletions, and removes the driver's filter registration, service, certificate and boot plan.

State directory: `~/.msfirmware` (override with `MSFIRMWARE_STATE_DIR`).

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
| `...\CurrentControlSet\Enum\{USB,USBSTOR,SCSI,PCI}\...\FriendlyName` | Device-instance names read by Device Manager, `Win32_PnPEntity` and the setup API; USB joined by VID/PID, disks by verified model, PCI by the real GPU name, so a rename never guesses |
| Disk PnP instance keys (`Enum\USBSTOR\...\<serial>&0`, `Services\disk\Enum`) | The storage filter rewrites the serial in `IRP_MN_QUERY_ID` (`InstanceID`/`DeviceSerialNumber`) at boot; apply renames the existing instance key and `Services\disk\Enum` path in lockstep so the real serial does not survive in the Enum tree |
| Monitor EDID blocks (`Enum\DISPLAY\...\Device Parameters\EDID`) | Manufacturer PNP id, product code, 32-bit serial, 0xFF serial descriptor, 0xFC name and checksum — read by `WmiMonitorID` and EDID editors |
| `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled` | Secure Boot registry mirror |
| Volume serials (boot sector) | `Win32_LogicalDisk.VolumeSerialNumber` fingerprint |
| `HKLM\SYSTEM\MountedDevices` + on-disk MBR signatures | Volume-GUID symbolic links and per-volume unique ids (MBR disk signature + partition offset, or GPT partition GUID); a stable disk/volume fingerprint that boot-time anti-cheat and disk tools read. Volume-GUID links are renamed (survives reboot via blob matching) and MBR signatures are patched on disk too, or the next reboot reverts them |
| On-disk GPT tables (partition + disk GUIDs) | Every GPT disk's partition-entry GUIDs and its disk GUID are rewritten on disk — primary *and* backup tables, both header copies, both CRC32s recomputed — and the `MountedDevices` 24-byte blobs are patched to the very same GUIDs in lockstep. partmgr rebuilds a GPT volume's unique id from the table at every boot and the mount manager matches by blob, so disk and registry must move together or the volume is treated as new |
| SMBIOS tables in memory (kernel driver) | Type 1 system UUID/serial/SKU/manufacturer/product/family, Type 2 baseboard serial/mfr/product, Type 3 chassis serial/mfr/version/asset tag, Type 4 processor identity (mfr, version, serial, asset/part number, speeds, core/thread counts), Type 17 per-DIMM memory identity, Type 0 BIOS vendor/version/ROM size, Type 9 slot designations, Type 16 physical array max capacity, Type 32 boot status, Type 38 IPMI identity — patched live and re-applied at boot from an obfuscated `DriverData` plan, *before* anti-cheat drivers load, so `GetSystemFirmwareTable`, WMI and direct firmware readers all report the spoofed identity (see [below](#kernel-driver-msfirmware)) |
| Storage IOCTL identity (kernel disk filter) | `STORAGE_DEVICE_DESCRIPTOR` (serial/model/firmware — what `Win32_DiskDrive.SerialNumber` reads), SCSI INQUIRY/VPD 0x80, ATA IDENTIFY, NVMe Identify Controller, `SMART_RCV_DRIVE_DATA`, and the PnP instance-id serial. The filter attaches as a DiskDrive class upper filter at boot |
| `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\*` | Rebuilt from CPUID on every boot; the boot-start driver rewrites the spoofed values at every boot so userland/WMI readers do not revert |

`HKLM\HARDWARE` is volatile (rebuilt at every boot); everything above lives under `SOFTWARE` / `CurrentControlSet`, so it persists — exactly when Vanguard reads it. Every `CurrentControlSet` write is mirrored to `ControlSet001` (and mirrored back on restore), since Vanguard reads both. The boot-start driver re-applies the SMBIOS, storage and CPU plans before Vanguard's driver loads.

**To use against Vanguard:**

1. Run the exe (double-click, or `spoofer.exe auto`) — it self-elevates and applies everything
2. **Reboot** — anti-cheat drivers only read these values when they load, and the storage filter attaches to the disk stacks at boot. (SMBIOS and CPU registry values are re-applied from the driver's DriverEntry at boot.)
3. `spoofer.exe verify` after the reboot to confirm every value persisted (before the reboot the storage checks report `skipped — reboot required`). Want a different identity? `spoofer.exe restore` + run the exe again.

**Limits (be honest):** the kernel driver covers SMBIOS tables, CPU registry values, the standard storage IOCTL surface (descriptor queries, buffered + kernel-mode direct SCSI/ATA pass-through, SMART IOCTL, NVMe identify), CPUID leaves and raw PCI config space via a resident fail-safe VMX shim (any VMX setup failure degrades to a warning and leaves Windows running natively), GPU subsystem IDs / EDID-over-cable via the display filter, and non-disk USB serial descriptors, but hardware-direct paths remain real: TPM NV storage and its endorsement key, the UEFI Secure Boot variable (`Confirm-SecureBootUEFI`), user-mode SCSI/ATA *direct-buffer* pass-through, the NIC's burned-in permanent MAC via NDIS OID, and CPUID leaves other than the planned brand-string/signature overrides. Without the driver (`-no-smbios`) all of its surfaces stay real.

## Kernel driver (msfirmware)

Registry writes cover everything Windows *caches*; the boot-start **msfirmware** kernel driver covers the surfaces userland cannot reach. One image, two roles: a control device for `spoofer.exe` and a DiskDrive class upper filter (`UpperFilters`) for disk identity.

- **SMBIOS tables in memory.** Patches Type 9 slot designations, Type 16 physical array max capacity, Type 32 boot status, Type 38 IPMI identity, Type 1 (system UUID, serial, SKU, manufacturer, product, family), Type 2 (baseboard serial, manufacturer, product, version), Type 3 (chassis serial, manufacturer, version, asset tag), Type 4 (processor manufacturer, version, serial, part number, speeds, core/thread counts — including the SMBIOS 3.0 extended count words), Type 17 (per-DIMM manufacturer, serial, asset tag, part number; unpopulated slots left alone), Type 0 (BIOS vendor, version). Every string patch is length-checked against its slot; over-long replacements are skipped with a warning, never truncated mid-string. (No per-structure checksum is synthesized: SMBIOS structures don't have one — only the entry point does.)
- **CPU registry values at boot.** `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` is rebuilt from CPUID every boot; the driver rewrites `ProcessorNameString`, `VendorIdentifier`, `Identifier`, `UpdateProcessorNameString` and `~MHz` from the boot plan during DriverEntry (and retries on disk PnP start if the key was not ready yet).
- **Storage identity via disk filter.** Added to the DiskDrive class `UpperFilters` at boot; rewrites the completion buffers of `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceProperty` descriptor — rebuild with the spoofed vendor/model/revision/serial, plus `StorageDeviceIdProperty` tokens and NVMe `StorageDeviceProtocolSpecificProperty`), `IOCTL_STORAGE_PROTOCOL_COMMAND` (NVMe Identify), `IOCTL_SCSI_PASS_THROUGH` (INQUIRY, VPD 0x80 serial), `IOCTL_ATA_PASS_THROUGH` (IDENTIFY, word-swapped strings), `SMART_RCV_DRIVE_DATA` (IDENTIFY output), and PnP `IRP_MN_QUERY_ID` (instance-id / device-serial-number serial, so the PnP instance path carries the spoofed serial). Entries are matched against the real serial/model the hardware reports, never by disk index.
- **Boot plan.** One obfuscated REG_BINARY value `DriverData` in the service key carries seven sections: SMBIOS byte patches (`SPPT`), storage rewrite table (`SPST`), CPU registry values (`SCPU`), CPUID leaf overrides (`SCPD`), raw PCI config overrides (`SCFG`), USB serial descriptors (`SUSB`), and GPU identity (`SGPU`). The driver decodes and applies all of them at DriverEntry and on the APPLY IOCTL. No literal "patch plan" value name or "Spoofer" strings appear in the binary.
- **How it installs.** On apply, the exe writes `msfirmware.sys` to `%SystemRoot%\System32\drivers\`, creates the `msfirmware` service (`Start=0`, `Group=Boot Bus Extender`, per-install random `Tag` (1-250) so it loads before late anti-cheat drivers), adds `msfirmware` to the DiskDrive class `UpperFilters` (original list backed up in state), signs the image with a self-signed code-signing certificate whose subject is the generic `Microsoft Windows Hardware Compatibility Publisher` (no "Spoofer"), and starts it. `msfirmware` is not a stock Windows service — unlike the old `mssmbios` name it does not overwrite Microsoft's own `C:\Windows\System32\drivers\mssmbios.sys` (the old release's leftover service/file/cert is detected by its `PatchPlan` value and cleaned up on apply/restore).
- **Verify & restore.** `spoofer verify` reads SMBIOS fields back through the driver, decodes and validates the boot plan (SMBIOS patch count, storage entries, CPU section), reads the rewritten disk identity via `\\.\PhysicalDriveN` (after the filter attaches at boot), checks the renamed instance keys, and confirms EDID/CPU registry values. `spoofer restore` reverts the live SMBIOS tables, restores the original `UpperFilters` list, deletes `DriverData`, removes the service key, removes the certificate, and deletes the driver file — if the image is still attached as a disk filter and cannot be unloaded, its deletion is scheduled for the next reboot via `MoveFileEx(... DELAY_UNTIL_REBOOT)`. Restore is never gated on driver state.
- **Opt out.** `-no-smbios` on `auto`/`spoof` runs registry-only (the exe keeps working standalone; the driver is purely additive).
- **Requires** admin (driver install) — the exe self-elevates automatically when you run it without one.

> **BitLocker:** patching the boot disk's MBR signature / GPT GUIDs can trigger a BitLocker recovery prompt. Spoofer queries `Win32_EncryptableVolume` before the disk-ID rewrites; when BitLocker is active on any volume it skips the on-disk MBR/GPT rewrites (volume-GUID link renames still apply) and prints a warning instead.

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

Spoofer changes everything a write or a filter can change — but some surfaces are hardware-direct or regenerated by Windows itself:

- **CPUID via a resident VMX shim.** The driver VMXONs on every online CPU at DriverEntry (only when VMX is available, not already locked by firmware, and not already under Hyper-V/KVM/VMware) and intercepts CPUID exits, substituting planned brand-string leaves (`0x80000002`–`0x80000004`) and the leaf-0x1 signature for profiles that change the CPU identity, and always zeroing the leaf-`0x40000000` hypervisor signature so the shim itself reads as bare metal. Topology leaves (`0x80000008` NC, leaf-7 max IDs) and leaf `0x16` clocks follow the profile's logical-processor and base/boost clock values when they change. Any setup failure degrades to a warning and Windows runs natively. `auto` keeps the detected CPU's model/vendor/cores/features so CPUID, SMBIOS Type 4, the boot-time CPU registry values and WMI agree; unplanned CPUID leaves stay real.
- **GPU hardware identity.** Registry caches (`Control\Video`, display class `DriverDesc`/`DriverVersion`, `Enum\PCI` FriendlyName) are spoofed, and the driver patches the GPU's PCI subsystem vendor/device IDs (config `0x2C`/`0x2E`) plus the EDID read over the display cable. The real VBIOS and NVIDIA GPU UUID are read from the card/driver and stay real.
- **Raw firmware / hardware paths.** TPM NV storage and the endorsement key, the UEFI Secure Boot variable (`Confirm-SecureBootUEFI`; the registry mirror is spoofed), the NIC's burned-in permanent MAC via NDIS OID, and raw SMART/ATA/NVMe pass-through from a caller that bypasses the disk class stack (e.g. kernel-mode direct port I/O) stay real. Monitor EDID over the cable and non-disk USB serial descriptors are covered by the driver filters. User-mode `Win32_Processor`/`Win32_VideoController` fields that Windows recomputes from CPUID/PCI at query time also remain real where they have no persisted counterpart.
- **Storage filter needs a reboot.** The DiskDrive upper filter attaches to the existing disk stacks at boot. Before the reboot, `verify` reports the storage entries as `skipped` with a reboot note; after it, they are `ok`.
- **PnP instance paths (partially rewritten).** Disk instance ids that embed the serial (`USBSTOR\...\<serial>&0`, `DeviceSerialNumber`) are rewritten by the filter and the persistent `Enum` key is renamed in lockstep; other instance paths (non-disk USB serials, port-generated `SCSI\...` paths) and the `DeviceID`/`HardwareID` model strings are left as-is to keep INF binding stable. The volatile `HKLM\HARDWARE` device tree rebuilds from the persistent `Enum` tree at each boot.
- **BitLocker.** When BitLocker is active the on-disk MBR signature / GPT GUID rewrites are skipped automatically (volume-GUID link renames still apply) so the disk's unique id does not move; suspend/disable BitLocker first if you need those rewritten too.
- **The driver is discoverable.** Each install derives a random driver identity (`drv` + 8 base-36 chars, from the profile's MachineGUID) used for the service name, device symlink, driver file and `UpperFilters` entry, and the driver derives its control-device name from its own loaded image path — so no fixed "msfirmware" name appears on disk or in the device namespace. After apply, IOCTL `0x805` unlinks the driver from `PsLoadedModuleList`, so module enumeration (anti-cheat, Task Manager, `sc`) no longer sees it at all. The boot-plan registry value itself carries a random 8-character name (the driver learns it from a `PlanName` REG_SZ in its own service key), the service DisplayName is picked from a list of boring Microsoft-style strings, and the driver file's timestamp is backdated to 2020. The plan value is obfuscated, the certificate subject is generic, the debug directory (PDB path) is stripped, the export module name is renamed, and the binary contains no "Spoofer" strings — but a deep auditor will still find a boot-start service in `System32\drivers\`, a DiskDrive `UpperFilters` entry, and a self-signed certificate trusted in Root/TrustedPublisher. That is the deliberate trade for firmware/storage/CPU coverage — opt out with `-no-smbios` if you'd rather have zero installed artifacts.
- **After restore the image may linger until reboot.** The boot-start driver cannot unload while its disk filter devices are attached, so restore removes the service, UpperFilters entry, plan and certificate immediately and schedules `msfirmware.sys` for deletion on the next reboot if it is still locked.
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