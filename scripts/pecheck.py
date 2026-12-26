#!/usr/bin/env python3
"""Verify a kernel .sys is loadable by the Windows/ReactOS kernel loader.

Policy (verified against ReactOS ntoskrnl/mm/ARM3/sysldr.c + sdk/lib/rtl/image.c
and against the real-Windows CI evidence):
  * PE32+ magic (0x20B), machine AMD64 (0x8664)
  * IMAGE_FILE_RELOCS_STRIPPED (0x0001) NOT set — ReactOS
    LdrRelocateImageWithBias returns Conflict (STATUS_CONFLICTING_ADDRESSES,
    load fails) whenever the flag is set, even for position-independent images.
  * IMAGE_FILE_DLL (0x2000) set — cosmetic on Windows (only sets
    DRVO_LEGACY_DRIVER when absent) but conventional for loadable images.
  * If no .reloc directory: the image MUST be fully position-independent
    (no absolute in-image pointers), because ReactOS applies no relocations
    and Windows must place it without fixing addresses. Scanned below.
  * DriverEntry exported — hedge for manual mappers / anti-cheat PE parsers
    (kernel loaders use AddressOfEntryPoint, never exports).
Usage: pecheck.py <file.sys>
"""
import struct
import sys

def main(path):
    data = open(path, "rb").read()
    if data[:2] != b"MZ":
        sys.exit("FAIL: no MZ signature")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        sys.exit("FAIL: no PE signature")
    # COFF header (starts right after the PE signature):
    #   +0 Machine, +2 NumberOfSections, +4 TimeDateStamp, +8 PtrSymTab,
    #   +12 NumSymbols, +16 SizeOfOptionalHeader, +18 Characteristics
    machine, numsec = struct.unpack_from("<HH", data, pe_off + 4)
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    chars = struct.unpack_from("<H", data, pe_off + 22)[0]
    opt = pe_off + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    subsystem = struct.unpack_from("<H", data, opt + 68)[0]
    opt_dirs_off = opt + (112 if magic == 0x20B else 96)
    reloc_rva, reloc_size = struct.unpack_from("<II", data, opt_dirs_off + 5 * 8)
    export_rva, export_size = struct.unpack_from("<II", data, opt_dirs_off + 0 * 8)

    ok = True
    def check(name, cond, detail=""):
        nonlocal ok
        print(("PASS" if cond else "FAIL") + f": {name} {detail}")
        ok = ok and cond

    check("PE32+ magic", magic == 0x20B, hex(magic))
    check("machine AMD64", machine == 0x8664, hex(machine))
    check("RELOCS_STRIPPED clear", not (chars & 0x0001), f"chars={chars:#06x}")
    check("DLL character bit set", bool(chars & 0x2000))

    sec_off = opt + opt_size
    def rva_to_off(rva):
        for i in range(numsec):
            base = sec_off + i * 40
            vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, base + 8)
            if vaddr <= rva < vaddr + max(vsize, rsize):
                return rva - vaddr + raddr
        return None

    if export_rva:
        eo = rva_to_off(export_rva)
        if eo is None:
            check("export dir mapped", False)
        else:
            name_rva, ordinal_base, num_names = struct.unpack_from("<III", data, eo + 12)
            names_rva = struct.unpack_from("<I", data, eo + 32)[0]
            no = rva_to_off(names_rva)
            found = None
            for i in range(num_names):
                n_rva = struct.unpack_from("<I", data, no + i * 4)[0]
                s = rva_to_off(n_rva)
                if s is None:
                    continue
                end = data.index(b"\0", s)
                if data[s:end] == b"DriverEntry":
                    found = True
            check("DriverEntry exported", found is True)
    else:
        check("export dir present", False, "(no exports)")

    # PIC scan: any 8-byte window (ANY alignment) inside initialized sections
    # whose value lies in [ImageBase, ImageBase+SizeOfImage) is an absolute
    # in-image pointer that would need a .reloc entry.
    if reloc_rva == 0 or reloc_size == 0:
        hits = 0
        for i in range(numsec):
            base = sec_off + i * 40
            name = data[base:base + 8].rstrip(b"\0").decode(errors="replace")
            vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, base + 8)
            scn_chars = struct.unpack_from("<I", data, base + 36)[0]
            if not (scn_chars & 0x20000000) or vsize == 0:
                continue  # not initialized data
            blob = data[raddr:raddr + rsize]
            for off in range(0, vsize - 7):
                val = struct.unpack_from("<Q", blob, off)[0]
                if image_base <= val < image_base + size_of_image:
                    hits += 1
                    if hits <= 5:
                        print(f"  absolute pointer: {name}+{off:#x} -> {val:#x}")
        check("PIC (no .reloc needed)", hits == 0,
              f"{hits} absolute in-image qwords" if hits else "(fully RIP-relative)")

    print(f"info: image_base={image_base:#x} size_of_image={size_of_image:#x} "
          f"subsystem={subsystem} (kernel loaders ignore subsystem)")
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main(sys.argv[1])