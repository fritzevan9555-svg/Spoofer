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

**The spoof is permanent.** It survives reboots, needs no maintenance, and running the exe again just reports what's already applied. Reboot once after the first run so kernel-level drivers (anti-cheat included) pick up the new identity — the storage filter attaches to the disk stacks at boot. Apply runs a pre-flight check first: it turns on Windows test-signing (`bcdedit /set testsigning on`) and, when another hypervisor already owns VMX, turns `hypervisorlaunchtype` off — both are boot-time settings, so the first reboot is required before the self-signed driver loads and the CPUID/PCI-config shim can launch. Pass `--reboot` to `auto` or `spoof --apply` to schedule a restart 5 seconds after apply (Windows only); the boot plan is persisted for the next boot either way.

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
-reboot            reboot 5s after apply so kernel drivers pick up the new identity (auto/spoof)
```

## What gets spoofed

- **CPU** — model, vendor, cores/threads, clocks, cache, features, serial/lot; the boot-start driver re-applies the spoofed CPU registry values at every boot and SMBIOS Type 4 (manufacturer, version, speed, core/thread counts, serial, asset tag, part number) plus Type 7 cache sizes are patched in memory. *(CPUID is intercepted by the driver's VMX shim; `auto` keeps the real CPU model/cores so CPUID, SMBIOS and WMI agree.)*
- **GPU** — name, vendor, VRAM, driver version, clocks, video-BIOS version, the persistent per-adapter `Control\Video` cache (including `Luid` and `AdapterUUID`), and the `Enum\PCI` adapter FriendlyName; PCI config-space vendor/device IDs, revision, and subsystem vendor/device IDs are patched by the driver's VMX config-space shim (`verify` independently checks the subsystem ID through DXGI)
- **RAM** — total, type, speed, per-module details, plus per-DIMM SMBIOS Type 17 identity (manufacturer, serial, asset tag, part number)
- **NPU** — presence, name, TOPS
- **Storage** — drive model, serial, firmware, capacity, BusType, media type, SMART health reported through **every storage read path**: `STORAGE_DEVICE_DESCRIPTOR` (`Win32_DiskDrive.SerialNumber` / `Get-PhysicalDisk` / `wmic`), SCSI INQUIRY + VPD 0x80 serial + VPD 0x83 identifiers, ATA IDENTIFY (buffered and user-mode direct-buffer pass-through, whose buffers the filter locks through an MDL, plus `SMART_RCV_DRIVE_DATA`), NVMe Identify Controller data, `IOCTL_STORAGE_FIRMWARE_GET_INFO` firmware revision, capacity (length/geometry/read-capacity) IOCTLs, the PnP instance-id serial (`USBSTOR\...\<serial>&0`, `DeviceSerialNumber`), and `VEN_`/`PROD_` tokens in PnP `DeviceID`/`HardwareIDs`; plus NTFS/FAT/exFAT **volume serials** (boot-sector patches, so `GetVolumeInformationW` reports the new value; exFAT boot-region checksums recomputed), the mount manager's **volume database** (`HKLM\SYSTEM\MountedDevices`: volume-GUID links renamed, MBR disk signatures and GPT partition GUIDs patched in the registry *and* on disk), and the on-disk **GPT tables** (disk GUID + every partition GUID, primary and backup copies, CRC32s recomputed)
- **Motherboard / BIOS / Chassis / TPM** — vendor, model, versions, serials, asset tags, Secure Boot registry mirror; SMBIOS Types 0/1/2/3/4/7/17/43 patched in memory, UEFI `SecureBoot`/`SetupMode`/`db`/`dbx`/`PK`/`KEK` variables rewritten, TPM NV indices rewritten and PCRs 0..23 extended (the EK is read and recorded; immutable without a platform-hierarchy reset)
- **Firmware (SMBIOS)** — system UUID, system/chassis/board/CPU/DIMM serials, SKU, asset tags, manufacturer/product strings, BIOS vendor/version/release date/ROM size, slot designations, cache sizes, IPMI identity, boot status and OEM strings (Types 0/1/2/3/4/7/9/11/16/17/32/35/38/41/43 + OEM-defined), patched into the live SMBIOS tables by the boot-start [kernel driver](#kernel-driver-per-install-identity) so WMI, `GetSystemFirmwareTable` and anti-cheat firmware reads all agree; the same boot plan rewrites ACPI OEM/table IDs across the RSDP/RSDT/XSDT with checksums and replaces the ACPI MSDM OEM-key table body
- **PCIe** — device list with vendor/class (GPU `Enum\PCI` FriendlyName rewritten; raw PCI config overrides — GPU vendor/device, revision and subsystem IDs — patched by the driver's VMX config-space shim)
- **Power** — PSU wattage/efficiency, rails, fans, battery
- **Network** — adapter names, MAC addresses (registry `NetworkAddress`/`NodeId`/`DUID`), link status, and saved-network history (`NetworkList` SSIDs + signature blobs); the permanent MAC is written to `PermanentAddress` on the adapter class key and `Enum\PCI` instance keys so registry readers and miniports that honor the keyword see the spoofed burned-in address
- **Displays / Audio / Webcams** — names, resolutions, device types; monitor **EDID** base blocks rewritten under `Enum\DISPLAY` (manufacturer PNP id, product code, numeric + 0xFF serial descriptor, 0xFC name, checksum valid) so `WmiMonitorID` and EDID readers see the spoofed monitor
- **USB / Peripherals** — device names, VID/PID (class `DriverDesc` + `Enum` FriendlyName); non-disk USB serial string descriptors are rewritten by the driver's USB filter (`SUSB` boot-plan section), registered as an upper filter on the USB/HID/Image/Display/Monitor/Media class stacks alongside DiskDrive
- **Identifiers** — Machine GUID, computer name, hardware UUID, product/install IDs (ProductId, InstallDate, DigitalProductId blobs, SQM/Windows Update/HwProfile GUIDs, TCP/IP NodeId + DHCPv6 DUID), NetworkList history, Secure Boot state mirror; also purges the spoofer's own Prefetch/AppCompatCache/Amcache/UserAssist/SRUDB/SetupAPI traces
- **Sensors** — temperatures/fans/battery with simulated jitter when spoofed
- **Health** — uptime, boot count, error counters

## How it works

- **Windows:** values are written to the registry (e.g. `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\ProcessorNameString`, `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, device-class keys) and `WM_SETTINGCHANGE` is broadcast so apps pick up changes. Every original value is backed up to `~/.msfirmware/state.json` (XOR-obfuscated) before being touched. On top of the registry, the boot-start kernel driver — installed under a per-install name (e.g. `drvmbk1y8dg`, derived from the profile's MachineGUID; legacy fallback `msfirmware`) — patches the SMBIOS firmware tables in memory (Types 0/1/2/3/4/7/9/11/16/17/32/35/38/41/43 + OEM-defined), rewrites ACPI OEM/table IDs + MSDM, re-applies the CPU registry values at boot, runs the CPUID/PCI-config VMX shim, and attaches as a DiskDrive class upper filter that rewrites the drive identity every storage read path returns (serial/model/firmware/capacity/BusType + PnP instance serial and `VEN_`/`PROD_` tokens, including user-mode direct-buffer pass-through).
- **macOS / Linux:** spoofed values are exported as `SPOOF_*` environment variables via `~/.spoofer/env.sh` (source it in your shell, or use `spoofer env`).
- **Restore** replays the backups recorded in the state file, including deletions, reverts the UEFI/TPM/NIC rewrites, and removes the driver's filter registration, service, certificate and boot plan.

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
| SMBIOS tables in memory (kernel driver) | Type 1 system UUID/serial/SKU/manufacturer/product/family, Type 2 baseboard serial/mfr/product, Type 3 chassis serial/mfr/version/asset tag, Type 4 processor identity (mfr, version, serial, asset/part number, speeds, core/thread counts), Type 7 cache sizes, Type 17 per-DIMM memory identity, Type 0 BIOS vendor/version/date/ROM size, Type 9 slot designations, Type 16 physical array max capacity, Type 32 boot status, Type 38 IPMI identity, Type 43 TPM identity, Types 11/35/41 + OEM-defined OEM strings — patched live and re-applied at boot from an obfuscated per-install boot-plan value (random 8-char value name stored in `PlanName`), *before* anti-cheat drivers load, so `GetSystemFirmwareTable`, WMI and direct firmware readers all report the spoofed identity; the same plan rewrites ACPI OEM/table IDs (RSDP/RSDT/XSDT + checksums) and the MSDM table body (see [below](#kernel-driver-per-install-identity)) |
| Storage IOCTL identity (kernel disk filter) | `STORAGE_DEVICE_DESCRIPTOR` (serial/model/firmware/capacity/BusType — what `Win32_DiskDrive.SerialNumber` reads), SCSI INQUIRY/VPD 0x80/VPD 0x83, ATA IDENTIFY, NVMe Identify Controller, `STORAGE_FIRMWARE_GET_INFO` firmware revision, `SMART_RCV_DRIVE_DATA`, capacity IOCTLs, and PnP `IRP_MN_QUERY_ID` (serial-bearing ids + `VEN_`/`PROD_` tokens in `DeviceID`/`HardwareIDs`); buffered and user-mode direct-buffer pass-through (buffers locked via MDL). The filter attaches as a DiskDrive class upper filter at boot |
| `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\*` | Rebuilt from CPUID on every boot; the boot-start driver rewrites the spoofed values at every boot so userland/WMI readers do not revert |

`HKLM\HARDWARE` is volatile (rebuilt at every boot); everything above lives under `SOFTWARE` / `CurrentControlSet`, so it persists — exactly when Vanguard reads it. Every `CurrentControlSet` write is mirrored to `ControlSet001` (and mirrored back on restore), since Vanguard reads both. The boot-start driver re-applies the full boot plan (SMBIOS, storage, CPU, CPUID, PCI, USB, GPU, ACPI, MSDM) before Vanguard's driver loads.

**To use against Vanguard:**

1. Run the exe (double-click, or `spoofer.exe auto`) — it self-elevates and applies everything
2. **Reboot** — anti-cheat drivers only read these values when they load, and the storage filter attaches to the disk stacks at boot. On a first apply this reboot also activates pre-flight boot settings (`testsigning` / `hypervisorlaunchtype`) before the driver and VMX shim can load. (SMBIOS, ACPI/MSDM and CPU registry values are re-applied from the driver's DriverEntry at boot.)
3. `spoofer.exe verify` after the reboot to confirm every value persisted (before the reboot the storage checks report `skipped — reboot required`). Want a different identity? `spoofer.exe restore` + run the exe again.

**Limits (be honest):** the kernel driver covers SMBIOS tables (Types 0/1/2/3/4/7/9/11/16/17/32/35/38/41/43 + OEM-defined), CPU registry values, ACPI OEM/table IDs + MSDM, the standard storage IOCTL surface (descriptor/capacity/BusType/firmware-info queries, buffered + user-mode direct-buffer SCSI/ATA pass-through, SMART, NVMe identify, PnP `DeviceID`/`HardwareIDs` `VEN_`/`PROD_` tokens), CPUID leaves and feature bits (superset rule) and raw PCI config space via a resident fail-safe VMX shim (any VMX setup failure degrades to a warning and leaves Windows running natively), GPU PCI IDs/subsystem IDs + revision, UEFI `SecureBoot`/`SetupMode`/`db`/`dbx`/`PK`/`KEK` variables, TPM NV rewrites (ordinary/counter/extend/bits) and PCRs 0..23, monitor PnP codes, and the disk PnP instance serial; the registry-side `PermanentAddress` covers the NIC permanent MAC. The VMX shim also traps hardware-direct I/O: the full 128-byte RTC CMOS image, both legacy-ATA channels (primary 0x1F0–0x1F7/0x3F6 and secondary 0x170–0x177/0x376, deviceless), PCI configuration space via an EPT identity map that punches MCFG/MMCONFIG windows into MMIO (per-CPU degrade fallback), and string I/O (INS/OUTS, REP) for those ports. What remains real (v1.50.0): the SAM machine SID (stored binary in the SAM hive `Domains\Account`, not a registry value; only the Windows Update `AccountDomainSid` copy is rewritten), the EK cert chain being OEM-signed (factory key required; the chain is now fully deterministic and verifiable — leaf SKID/AKID present, keys derived from the EK unique, leaf signed by a fresh intermediate — but anyone holding the EK unique can re-derive the chain), and the far-pointer descriptor-table base when the selector has non-zero type bits or the GDTR read faults (falls back to legacy `seg<<4`). EVEX K-mask (`aaa!=0`), EVEX gather/scatter, and GDTR descriptor-table far bases are decoded. **Unban proof:** after apply + reboot, `UnbanReport` (internal/spoof/unban.go) checks MachineGUID, motherboard serial, system UUID, BIOS serial and disk serial all differ from the pre-apply report — all five must pass before re-queueing in Vanguard (planner-level evidence: `TestUnbanEndToEnd`). FDC/LPT/COM/DMA port I/O is trapped deviceless (0xFF), `OID_GEN_PERMANENT_ADDRESS` is answered from the storage-plan digits, Keyboard/Mouse/PnPDevice/USBDevice/Bluetooth/SmartCard/WPD/Net class filters are registered, and AMD BMI1/BMI2 are emitted on leaf 0x80000001 ECX (29/22). UEFI SecureBoot/SetupMode are re-asserted with a PCR7 extend after reboot when BitLocker is suspended. ATA PIO tracks multi-sector counts (LBA advances per drained sector) and data reads answer 0xFFFF ("no device") when no valid IDENTIFY was latched; string-I/O emulation preserves the untransferred ECX remainder on a fault mid-rep. Under active BitLocker the UEFI `SecureBoot`/`db`/`dbx`/`PK`/`KEK` writes are skipped to keep PCR7 stable. The driver is x86_64 only — ARM64 Windows gets registry-only spoofing. Without the driver (`-no-smbios`) all of its surfaces stay real.

## Kernel driver (per-install identity)

Registry writes cover everything Windows *caches*; the boot-start kernel driver — installed under a per-install name (e.g. `drvmbk1y8dg`; legacy fallback `msfirmware`) — covers the surfaces userland cannot reach. One image, two roles: a control device for `spoofer.exe` and a DiskDrive class upper filter (`UpperFilters`) for disk identity.

- **SMBIOS tables in memory (Types 0/1/2/3/4/7/9/11/16/17/32/35/38/41/43 + OEM-defined).** Patches Type 9 slot designations, Type 16 physical array max capacity, Type 32 boot status, Type 38 IPMI identity, Type 1 (system UUID, serial, SKU, manufacturer, product, family), Type 2 (baseboard serial, manufacturer, product, version, asset tag), Type 3 (chassis serial, manufacturer, version, asset tag, type), Type 4 (processor manufacturer, version, serial, asset/part number, ID, family, voltage, speeds, core/thread counts — including the SMBIOS 3.0 extended count words), Type 7 L1/L2/L3 cache sizes, Type 17 (per-DIMM manufacturer, serial, asset tag, part number, size, speeds, configured voltage; unpopulated slots left alone), Type 0 (BIOS vendor, version, release date, ROM size), Type 43 (TPM vendor, spec, firmware, description), and OEM strings (Types 11/35/41 and OEM-defined 128-254). Every string patch is length-checked against its slot; over-long replacements are skipped with a warning, never truncated mid-string. (No per-structure checksum is synthesized: SMBIOS structures don't have one — only the entry point does.)
- **CPU registry values at boot.** `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` is rebuilt from CPUID every boot; the driver rewrites `ProcessorNameString`, `VendorIdentifier`, `Identifier`, `UpdateProcessorNameString`, `VendorDescription` and `~MHz` from the boot plan during DriverEntry (and retries on disk PnP start if the key was not ready yet).
- **Storage identity via disk filter.** Added to the DiskDrive class `UpperFilters` at boot; rewrites the completion buffers of `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceProperty` descriptor — rebuilt with the spoofed vendor/model/revision/serial plus capacity/BusType, `StorageDeviceIdProperty` tokens, and NVMe `StorageDeviceProtocolSpecificProperty`), `IOCTL_STORAGE_PROTOCOL_COMMAND` (NVMe Identify), `IOCTL_SCSI_PASS_THROUGH` / `*_DIRECT` (INQUIRY, VPD 0x80 serial, VPD 0x83 identifiers), `IOCTL_ATA_PASS_THROUGH` / `*_DIRECT` (IDENTIFY), `SMART_RCV_DRIVE_DATA` (IDENTIFY output), `IOCTL_STORAGE_FIRMWARE_GET_INFO` (slot firmware revision), `IOCTL_DISK_GET_LENGTH_INFO` / `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` / `IOCTL_STORAGE_READ_CAPACITY` (capacity), and PnP `IRP_MN_QUERY_ID` (instance-id / device-serial-number serial plus `VEN_`/`PROD_` tokens in `DeviceID`/`HardwareIDs`). User-mode `*_DIRECT` pass-through buffers are locked behind an MDL at dispatch so the completion routine can rewrite the returned identity. Entries are matched against the real serial/model the hardware reports, never by disk index.
- **ACPI / MSDM.** The boot plan's ACPI section rewrites the OEM ID / OEM table ID in every ACPI table reachable from the RSDP (plus the RSDP's own OEM ID, preferring XSDT over RSDT) and recomputes each table's checksum byte; the MSDM section replaces the MSDM table body with a deterministic fake OEM key blob and fixes its length/checksum. Fail-safe: a table with an unexpected signature/length or an invalid RSDP is skipped rather than corrupting the walk.
- **Boot plan.** One obfuscated REG_BINARY value in the service key carries ten sections: SMBIOS byte patches (`SPPT`), storage rewrite table (`SPST`), CPU registry values (`SCPU`), CPUID leaf overrides (`SCPD`), raw PCI config overrides (`SCFG`), USB serial descriptors (`SUSB`), GPU identity + EDID (`SGPU`), ACPI OEM identity (`ACPI`), MSDM OEM key body (`MSDM`), and monitor PnP codes (`SPMN`). The value name is a per-install 8-character random name derived from the driver name and stored in the service key's `PlanName` REG_SZ (legacy fallback `DriverData`), so no literal "patch plan" value name appears in the registry; the driver decodes and applies all sections at DriverEntry and on the APPLY IOCTL. The binary contains no "Spoofer" strings.
- **How it installs.** On apply, the exe derives the per-install driver name (`drv` + 8 base-36 chars from the profile's MachineGUID, e.g. `drvmbk1y8dg`; empty/legacy state falls back to `msfirmware`), then writes the embedded image to `%SystemRoot%\System32\drivers\<name>.sys` and registers the `<name>` service with `CreateServiceW` (`Start=0`, `Group=Boot Bus Extender`, per-install random `Tag` (1-250) so it loads before late anti-cheat drivers, boring Microsoft-style `DisplayName`). It adds `<name>` to the DiskDrive class `UpperFilters` (original list backed up in state), writes the obfuscated boot plan under its random value name with `PlanName`, signs the image with a self-signed code-signing certificate whose subject is the generic `Microsoft Windows Hardware Compatibility Publisher` (no "Spoofer") trusted in Root/TrustedPublisher, and starts it. Pre-flight enables test-signing and, when another hypervisor owns VMX, disables `hypervisorlaunchtype`; both are boot-time settings, so the first apply warns that a reboot is required before the self-signed driver loads and the VMX shim launches (Secure Boot/HVCI are warned about too). Unlike the old `mssmbios` name it does not overwrite Microsoft's own `C:\Windows\System32\drivers\mssmbios.sys` (the old release's leftover service/file/cert is detected by its `PatchPlan` value and cleaned up on apply/restore).
- **Verify & restore.** `spoofer verify` reads SMBIOS fields back through the driver, decodes and validates the boot plan (SMBIOS patch count, storage entries, CPU section), reads the rewritten disk identity via `\\.\PhysicalDriveN` (after the filter attaches at boot), checks the renamed instance keys, confirms EDID/CPU registry values, reads back the UEFI variables, TPM NV/PCRs and NIC instance keys, and independently reads the GPU subsystem ID through DXGI. `spoofer restore` reverts the live SMBIOS tables, restores the original `UpperFilters` list, reverts the UEFI/TPM/NIC writes (PCRs are re-extended with the original digest since they cannot be un-extended), deletes the random boot-plan value and `PlanName`, removes the service key, removes the certificate, and deletes the driver file — if the image is still attached as a disk filter and cannot be unloaded, its deletion is scheduled for the next reboot via `MoveFileEx(... DELAY_UNTIL_REBOOT)`. Restore is never gated on driver state.
- **Opt out.** `-no-smbios` on `auto`/`spoof` runs registry-only (the exe keeps working standalone; the driver is purely additive).
- **Requires** admin (driver install) — the exe self-elevates automatically when you run it without one. A self-signed driver needs Secure Boot + HVCI off (pre-flight warns); `-reboot` schedules the restart from `auto`/`spoof --apply`.

> **BitLocker:** patching the boot disk's MBR signature / GPT GUIDs can trigger a BitLocker recovery prompt. Spoofer queries `Win32_EncryptableVolume` before the disk-ID rewrites; when BitLocker is active on any volume it tries to suspend protection (`manage-bde -protectors -disable`, lasting until next reboot) and applies the on-disk rewrites during suspension, falling back to skipping the on-disk MBR/GPT rewrites (volume-GUID link renames still apply) with a warning if suspension fails. UEFI `SecureBoot`/`db`/`dbx`/`PK`/`KEK` writes are skipped under BitLocker to keep PCR7 stable.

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

- **CPUID via a resident VMX shim.** The driver VMXONs on every online CPU at DriverEntry (only when VMX is available, not already locked by firmware, and not already under Hyper-V/KVM/VMware) and intercepts CPUID exits, substituting planned brand-string leaves (`0x80000002`–`0x80000004`) and the leaf-0x1 signature for profiles that change the CPU identity, and always zeroing the leaf-`0x40000000` hypervisor signature so the shim itself reads as bare metal. Topology leaves (`0x80000008` NC, leaf-1 max IDs) and leaf `0x16` clocks follow the profile's logical-processor and base/boost clock values when they change. Feature bits (leaf 1 ECX/EDX, leaf 7) follow the profile's `features` under the superset rule — a bit is set only when the target declares it *and* the physical chip reports it — so no #UD is raised; unplanned leaves stay real. Any setup failure degrades to a warning and Windows runs natively. `auto` keeps the detected CPU's model/vendor/cores/features so CPUID, SMBIOS Type 4, the boot-time CPU registry values and WMI agree. The same shim also traps hardware-direct I/O — the full 128-byte RTC CMOS image (clock/control registers preserved, 0x2E/0x2F checksum recomputed when firmware uses it), both legacy-ATA channels (primary 0x1F0–0x1F7/0x3F6 and secondary 0x170–0x177/0x376, deviceless), PCI configuration space via an EPT identity map that punches the MCFG/MMCONFIG windows into MMIO (fail-safe: any decode doubt degrades the CPU out of EPT), and string I/O (INS/OUTS, REP) for those ports. The driver is x86_64 only: ARM64 Windows gets registry-only spoofing, no shim.
- **GPU hardware identity.** Registry caches (`Control\Video` including `DriverDesc`/`DriverVersion`/`VideoBIOS`/`Luid`/`AdapterUUID`, display class `DriverDesc`/`DriverVersion`, `Enum\PCI` FriendlyName) are spoofed, and the driver's VMX config-space shim patches the GPU's PCI vendor/device IDs, revision (`0x08` low byte) and subsystem vendor/device IDs (`0x2C`/`0x2E`); `verify` reads the subsystem ID back independently through `dxgi.dll`. The monitor EDID read over the DDC cable, the real VBIOS contents, and an NVIDIA card's hardware GPU UUID are read from the card/driver and stay real (the registry `AdapterUUID` value is spoofed).
- **Raw firmware / hardware paths.** The VMX shim traps hardware-direct I/O for the full 128-byte RTC CMOS image, both legacy-ATA channels, PCI configuration space (EPT/MMCONFIG, with a per-CPU degrade fallback), and string I/O (INS/OUTS, REP) on those ports. What remains real: other direct port I/O, MMCONFIG accesses the MOV-family decoder cannot decode (degrades to native), DDC EDID extension blocks read live off the cable (registry base + extension copies are patched with per-block checksums, and monitor PnP codes are rewritten by the Monitor-class filter), and unplanned CPUID leaves (leaf 0xD XCR0 is gated on AVX/AVX-512 drops). ATA PIO tracks multi-sector counts (LBA advances per drained sector); string-I/O emulation preserves the untransferred ECX remainder on a fault mid-rep. TPM: the endorsement key itself is immutable (read and recorded; only a platform-hierarchy `PlatformCreate` can change it, and the EK cert NV index `0x01C00002` is never touched); PCRs 0..23 are extended; counters are one-way (NV_Increment cannot be un-done — the original value is recorded in state, not restorable); ordinary, counter, extend, bits, PIN, auth-policy and platform-create NV indices are rewritten (policy indices via `PolicyNV` sessions). Non-disk USB serial descriptors are rewritten only on the class stacks the filter registers on (USB/HID/Image/Display/Monitor/Media); USB device classes outside those, or descriptors that differ from the planned real bytes, are seen as-is. The NIC `PermanentAddress` keyword covers registry readers and miniports that honor it; a miniport that reads `OID_GEN_PERMANENT_ADDRESS` straight from hardware can still return the burned-in MAC. Under active BitLocker the UEFI `SecureBoot`/`db`/`dbx`/`PK`/`KEK` writes are skipped (PCR7). User-mode `Win32_Processor`/`Win32_VideoController` fields that Windows recomputes from CPUID/PCI at query time also remain real where they have no persisted counterpart.
- **Storage filter needs a reboot.** The DiskDrive upper filter attaches to the existing disk stacks at boot. Before the reboot, `verify` reports the storage entries as `skipped` with a reboot note; after it, they are `ok`.
- **PnP instance paths (partially rewritten).** Disk instance ids that embed the serial (`USBSTOR\...\<serial>&0`, `DeviceSerialNumber`) are rewritten by the filter and the persistent `Enum` key is renamed in lockstep; the filter also rewrites `VEN_`/`PROD_` tokens in `IRP_MN_QUERY_ID` `DeviceID`/`HardwareIDs` responses. The persistent Enum device-ID key names and other instance paths (non-disk USB serials, port-generated `SCSI\...` paths) are left as-is to keep INF binding stable. The volatile `HKLM\HARDWARE` device tree rebuilds from the persistent `Enum` tree at each boot.
- **BitLocker.** When BitLocker is active Spoofer tries to suspend protection (`manage-bde -protectors -disable`, until next reboot) so the on-disk MBR signature / GPT GUID rewrites can apply during suspension; if suspension fails, those rewrites are skipped automatically (volume-GUID link renames still apply) so the disk's unique id does not move. UEFI `SecureBoot`/`db`/`dbx`/`PK`/`KEK` writes are skipped under BitLocker to keep PCR7 stable.
- **The driver is discoverable.** Each install derives a random driver identity (`drv` + 8 base-36 chars, from the profile's MachineGUID; empty/legacy seed falls back to `msfirmware`) used for the service name, device symlink, driver file and `UpperFilters` entry, with a randomized SCM `Tag` (1-250), and the driver derives its control-device name from its own loaded image path — so no fixed "msfirmware" name appears on disk or in the device namespace. After apply, IOCTL `0x805` unlinks the driver from `PsLoadedModuleList`, so module enumeration (anti-cheat, Task Manager, `sc`) no longer sees it at all. The boot-plan registry value itself carries a random 8-character name (the driver learns it from a `PlanName` REG_SZ in its own service key), the service DisplayName is picked from a list of boring Microsoft-style strings, and the driver file's timestamp is backdated to 2020. The plan value is obfuscated, the certificate subject is generic, the debug directory (PDB path) is stripped, the export module name is renamed, and the binary contains no "Spoofer" strings — but a deep auditor will still find a boot-start service in `System32\drivers\`, a DiskDrive `UpperFilters` entry, and a self-signed certificate trusted in Root/TrustedPublisher. That is the deliberate trade for firmware/storage/CPU coverage — opt out with `-no-smbios` if you'd rather have zero installed artifacts.
- **After restore the image may linger until reboot.** The boot-start driver cannot unload while its disk filter devices are attached, so restore removes the service, UpperFilters entry, plan and certificate immediately and schedules `<driverName>.sys` (e.g. `drvmbk1y8dg.sys`; legacy `msfirmware.sys`) for deletion on the next reboot if it is still locked.
- **RegisterProducts (names + GUID values).** Subkey names under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\RegisterProducts` are renamed to carry the spoofed MachineGUID suffix (whole subtree moves with `RegRenameKey`, recorded in state for restore). GUID-shaped substrings in `REG_SZ` values are rewritten to the spoofed MachineGUID; the value blob layout inside each subkey is still unpinned (no authoritative spec found), so binary blobs are never rewritten.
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
go build -ldflags "-X github.com/fritzevan9555-svg/msfirmware/internal/cli.Version=1.6.0" -o spoofer .
```

CI (`.github/workflows/build.yml`) runs `go vet ./...` and `go test ./...` on Ubuntu, Windows and macOS, cross-builds the release binaries, and on Windows builds the WDK-less driver with `zig cc` + `cmd/fiximport`, signs it with a self-signed test certificate, and exercises the loader/SCM path plus an end-to-end `spoofer auto` → `verify` → `restore` run. A separate `reboot-verify` job runs on a fresh Windows runner, re-applies the same seed and asserts the boot-start service (`Start=0`) and obfuscated boot plan are registered; the in-job reboot was removed from `driver-test` because a GitHub-hosted runner that reboots mid-step loses its connection and cancels the job, so CI does not reboot within any job.

## License

MIT