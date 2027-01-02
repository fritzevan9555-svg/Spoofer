# Handoff — Spoofer "100% undetectable" (next agent)

Read this first, then `README.md` ("Honest limitations") and `git log --oneline -20`.
Repo: `github.com/fritzevan9555-svg/Spoofer`, branch `main`. Host is macOS;
Windows runtime is proven only via GitHub Actions (`driver` job).

## Released state

- **v1.44.0** pending (Wave 12: ATA multi-sector + string-I/O ECX remainder,
  CPUID leaf 0xD XCR0, TPM PIN/policy/platform-create, EDID extension blocks,
  SCSI Enum renames, RegisterProducts GUID values; CI `53294957907` 7/7 green).
  v1.43.0 and v1.42.0 published. Embed-refresh commits after each tag are on `main`.
- Waves 1–9 released as v1.36.0–v1.40.0. Wave 10 core shipped in v1.41.0:
  `DriverStatusLine()` live STATUS proof, TPM class upper filter,
  phantom ntoskrnl import fixes (`InterlockedIncrement`, `MmGetSystemAddressForMdlSafe`,
  `___chkstk_ms`), uninstall demote/restart, `NtQueryDirectoryObject`
  7-arg fix (see below).

## THE blocker: driver CI job is red — FIXED by parallel agent (verify green)

Root cause was the driver's `AddDevice` flag (legacy; set `NtUnloadDriver`
failing), plus a DriverEntry readback at end of uninstall; `187e93f` cleaned
up to a single canonical `NtUnloadDriver` call. `MaximumLength`/`Length`/Zw
experiments all failed — do not re-litigate them.

### Proven facts (do not re-litigate)

- `\Driver\drv<8 base-36>` **exists** in the directory dump (193 entries,
  parsed names correct, e.g. `\Driver\drvmbk1y8dg`).
- `freshdrv` (a fresh demand-start instance of the same `.sys`, started with
  `sc start`, exit 183 = already started) also fails `NtUnloadDriver` → `0xC0000061`.
- Name forms all fail: `drv…`, `\Driver\drv…`,
  `\Registry\Machine\System\CurrentControlSet\Services\drv…`.
- Proc resolves fine (`Find()` errors `<nil>`); `NtQueryDirectoryObject`
  signature is **7 args**: `(Handle, Buffer, Length, ReturnSingleEntry,
  RestartScan, Context *ULONG, ReturnLength *ULONG)` (ReactOS
  `sdk/include/ndk/obfuncs.h`). Earlier 6-arg form faulted `0xC0000005`.
- `DriverUnload = SmbiosUnload` is set correctly (disasm-verified, `DriverUnload @ 0x68`);
  a demand-start minimal driver unloads fine in stage 8. So the bug is in the
  `NtUnloadDriver` call itself (likely the `UNICODE_STRING` header) or in the
  driver still being bound to a device stack at that moment.
- Restore order verified: DiskDrive + class `UpperFilters` are restored
  **before** `uninstallDriverService`; `driverServiceRunning` is truthful
  (`state==4` via plain `QueryServiceStatus`).

### Current wave: Wave 11 — RegisterProducts

`85b505d` renames every `RegisterProducts` subkey with a MachineGUID suffix;
`51f8f16` claimed to move `RegisterProductRecord` to `engine.go` but missed
the `State` field — fixed in the commit after `51f8f16`. Verify run
`53285240456` green, then cut **v1.43.0**.

### Debug clutter to remove once green

In `internal/spoof/smbiosdrv_windows.go` (`uninstallDriverService` /
`dumpDriverObjects` / `unloadDriverByName`): `Find()` prints, `sc query`
dumps, print-all `\Driver\` names, `freshdrv` control, the 3 name forms.
Keep the one canonical `unloadDriverByName(driverSvcName)` + poll loop.

## Work loop (obey it)

1. `GOOS=windows GOARCH=amd64 /Users/fritzhandoko/tools/go/bin/go build ./...`
2. Commit, push, `gh run watch <id> --exit-status` (never `sleep` to wait
   for GitHub), read the `driver` job log.
3. Release: tag `vX.Y.Z`, `VERSION=vX.Y.Z ZIG=.swarm/zig-aarch64-macos-0.17.1/zig
   ./scripts/build.sh`, `gh release create` with 6 `dist/msfirmware-*` assets,
   then embed-refresh commit + push.

## Remaining surfaces to 100% (README "Honest limitations" is the spec)

Fix in this order; each needs CI proof, not hope:

1. **Uninstall** (above) — gate everything else on a green `driver` job.
2. **RegisterProducts** — `HKLM\...\CurrentVersion\RegisterProducts` blob layout
   unpinned (no authoritative spec found yet). Pin ReactOS/ShowKeyPlus spec,
   then spoof; keep honest if still unpinned.
3. **TPM** — EK itself immutable (only `PlatformCreate` changes it, done);
   PIN counters + auth-policy indices still skipped; counters one-way.
   No TPM on GitHub runners → reboot-verify asserts skip; needs bare-metal
   proof or a TPM emulator job.
4. **GPU** — real VBIOS contents, DDC EDID extension blocks (base block +
   `Enum\DISPLAY` rewritten), NVAPI/ADL hardware GPU UUID.
5. **NIC** — burned-in `OID_GEN_PERMANENT_ADDRESS`; registry
   `NetworkAddress`/`PermanentAddress` done.
6. **ATA/CMOS** — ATA PIO is single-sector-per-command; string-I/O (INS/OUTS,
   REP) emulation partial on mid-REP fault; MMCONFIG MOV-decode misses
   degrade CPU out of EPT.
7. **CPUID** — unplanned leaves stay real; AMD BMI residual; superset rule
   (emitted = targetDesired & nativePresence) must stay; hypervisor
   signature leaf `0x40000000` zeroed only when shim active.
8. **ARM64 Windows** — registry-only, no VMX shim (x86_64-only driver).
   Real fix = ARM64 driver + EL2 shim, or document forever.
9. **PnP instance paths** — persistent `Enum` key names, non-disk USB serials,
   `SCSI\...` port-generated paths left as-is for INF binding stability.
10. **BitLocker/volume serials** — `GetVolumeInformationW` cached until
    remount/reboot; UEFI SecureBoot/db/dbx/PK/KEK skipped under BitLocker.

## Definition of done ("never detected")

- `driver` + `gate` + `reboot-verify` all green on one push; no debug prints.
- Every item above either fixed with a test/CI assert, or README "Limits"
  updated to say exactly what is still real (honesty rule: never claim a
  surface spoofed that is only registry-cached).
- New release tag + 6 assets + embed-refresh commit on `main`.
