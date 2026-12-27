// Command fiximport rewrites the DLL name recorded in a PE's import
// directory. The WDK-less toolchain (zig cc / lld-link) records the import
// DLL name verbatim from the input file's basename, so linking against a
// stub named "ntoskrnl.dll" produces an import descriptor saying
// "ntoskrnl.dll". But the kernel loader (ReactOS sysldr.c MiResolveImageReferences,
// mirrored by Windows) matches imports against PsLoadedModuleList entries by
// BaseDllName — and the kernel module's BaseDllName is "ntoskrnl.exe". A
// case-insensitive full-string compare therefore fails for "ntoskrnl.dll" and
// the driver load aborts.
//
// This tool parses the PE import directory and rewrites each descriptor whose
// Name matches one of the -from patterns to the corresponding -to string.
// Because the replacement must not change the file layout, -from and -to must
// be the same length (e.g. "ntoskrnl.dll" -> "ntoskrnl.exe", both 12 bytes).
//
// With -zerobuildtime it also zeroes every embedded timestamp (COFF
// TimeDateStamp, optional-header TimeDateStamp, and each debug-directory
// entry), so the same source always produces byte-identical output. That is
// what makes the committed embed comparable to a CI rebuild by hash —
// without it every link differs in a handful of timestamp bytes and the
// drift check is useless noise.
//
// Usage:
//
//	fiximport -in drv.sys -rename ntoskrnl.dll=ntoskrnl.exe [-zerobuildtime]
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
)

type fileError struct{ msg string }

func (e *fileError) Error() string { return e.msg }

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "fiximport: "+format+"\n", args...)
	os.Exit(1)
}

// peFile holds the raw bytes plus parsed header offsets.
type peFile struct {
	data    []byte
	coff    uint32 // start of COFF header
	opt     uint32 // start of optional header
	secBase uint32 // start of section headers
	nsec    int
}

func openPE(path string) (*peFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) < 0x40 {
		return nil, &fileError{"file too small to be a PE"}
	}
	e_lfanew := binary.LittleEndian.Uint32(data[0x3C:])
	if int(e_lfanew)+4 > len(data) || string(data[e_lfanew:e_lfanew+4]) != "PE\x00\x00" {
		return nil, &fileError{"missing PE signature"}
	}
	coff := e_lfanew + 4
	if int(coff)+20 > len(data) {
		return nil, &fileError{"truncated COFF header"}
	}
	nsec := int(binary.LittleEndian.Uint16(data[coff+2:]))
	optSize := uint32(binary.LittleEndian.Uint16(data[coff+16:]))
	opt := coff + 20
	secBase := opt + optSize
	if int(secBase)+nsec*40 > len(data) {
		return nil, &fileError{"truncated section headers"}
	}
	return &peFile{data: data, coff: coff, opt: opt, secBase: secBase, nsec: nsec}, nil
}

// rvaToOff converts an RVA to a file offset using the section table.
func (p *peFile) rvaToOff(rva uint32) (uint32, error) {
	for i := 0; i < p.nsec; i++ {
		s := p.secBase + uint32(i)*40
		vsize := binary.LittleEndian.Uint32(p.data[s+8:])
		vaddr := binary.LittleEndian.Uint32(p.data[s+12:])
		rawsize := binary.LittleEndian.Uint32(p.data[s+16:])
		rawptr := binary.LittleEndian.Uint32(p.data[s+20:])
		size := vsize
		if rawsize > size {
			size = rawsize
		}
		if rva >= vaddr && rva < vaddr+size {
			return rawptr + (rva - vaddr), nil
		}
	}
	return 0, &fileError{fmt.Sprintf("RVA 0x%X not mapped to any section", rva)}
}

// dataDirRVA returns the RVA/size of an optional-header data directory entry.
func (p *peFile) dataDir(idx int) (uint32, uint32) {
	// NumberOfRvaAndSizes at opt+108, data directories start at opt+112.
	nd := binary.LittleEndian.Uint32(p.data[p.opt+108:])
	if uint32(idx) >= nd {
		return 0, 0
	}
	base := p.opt + 112 + uint32(idx)*8
	return binary.LittleEndian.Uint32(p.data[base:]), binary.LittleEndian.Uint32(p.data[base+4:])
}

// cstring returns the NUL-terminated string at the given file offset.
func (p *peFile) cstring(off uint32) (string, uint32, error) {
	if int(off) >= len(p.data) {
		return "", 0, &fileError{"string offset past EOF"}
	}
	end := bytes.IndexByte(p.data[off:], 0)
	if end < 0 {
		return "", 0, &fileError{"unterminated string"}
	}
	return string(p.data[off : off+uint32(end)]), off + uint32(end) + 1, nil
}

func main() {
	var (
		in            = flag.String("in", "", "input/output PE file (patched in place)")
		pairs         = multiFlag{}
		zerobuildtime = flag.Bool("zerobuildtime", false, "zero all embedded timestamps for byte-reproducible output")
		stripdebug    = flag.Bool("stripdebug", false, "zero debug-directory data (PDB path strings) and drop the directory entry")
	)
	flag.Var(&pairs, "rename", "from=to pair (same length required); repeatable")
	flag.Parse()

	if *in == "" {
		fatalf("-in is required")
	}
	if len(pairs) == 0 && !*zerobuildtime {
		fatalf("at least one -rename from=to is required (or -zerobuildtime)")
	}

	// Build the rename map and validate equal lengths up front.
	rename := map[string]string{}
	for _, pr := range pairs {
		eq := bytes.SplitN([]byte(pr), []byte("="), 2)
		if len(eq) != 2 {
			fatalf("-rename %q: expected from=to", pr)
		}
		from, to := string(eq[0]), string(eq[1])
		if len(from) != len(to) {
			fatalf("-rename %q: from (%d bytes) and to (%d bytes) must be the same length so the file layout is unchanged", pr, len(from), len(to))
		}
		rename[from] = to
	}

	pe, err := openPE(*in)
	if err != nil {
		fatalf("%v", err)
	}

	if *stripdebug {
		// Zero each debug record's raw data (PDB path) then drop the
		// directory entry so the string is unfindable in the binary.
		if dbgRVA, dbgSize := pe.dataDir(6); dbgRVA != 0 && dbgSize >= 28 {
			if dbgOff, err := pe.rvaToOff(dbgRVA); err == nil {
				end := dbgOff + (uint32(dbgSize)/28)*28
				for off := dbgOff; off+28 <= end && off+28 <= uint32(len(pe.data)); off += 28 {
					sizeOfData := binary.LittleEndian.Uint32(pe.data[off+16:])
					rawPtr := binary.LittleEndian.Uint32(pe.data[off+24:])
					if rawPtr != 0 && sizeOfData != 0 && int(rawPtr)+int(sizeOfData) <= len(pe.data) {
						for i := uint32(0); i < sizeOfData; i++ {
							pe.data[rawPtr+i] = 0
						}
					}
				}
			}
		}
		if nd := binary.LittleEndian.Uint32(pe.data[pe.opt+108:]); nd > 6 {
			base := pe.opt + 112 + 6*8
			binary.LittleEndian.PutUint32(pe.data[base:], 0)
			binary.LittleEndian.PutUint32(pe.data[base+4:], 0)
			fmt.Printf("fiximport: stripped debug directory in %s\n", *in)
		}
	}

	if *zerobuildtime {
		zeroed := 0
		// COFF header TimeDateStamp.
		for _, off := range []uint32{pe.coff + 4, pe.opt + 4} {
			if int(off)+4 <= len(pe.data) {
				binary.LittleEndian.PutUint32(pe.data[off:], 0)
				zeroed++
			}
		}
		// Debug directory entries (IMAGE_DIRECTORY_ENTRY_DEBUG = 6): 28-byte
		// records, TimeDateStamp at +4.
		if dbgRVA, dbgSize := pe.dataDir(6); dbgRVA != 0 && dbgSize >= 28 {
			if dbgOff, err := pe.rvaToOff(dbgRVA); err == nil {
				end := dbgOff + (uint32(dbgSize)/28)*28 // whole 28-byte records
				for off := dbgOff; off+28 <= end && off+28 <= uint32(len(pe.data)); off += 28 {
					binary.LittleEndian.PutUint32(pe.data[off+4:], 0)
					zeroed++
				}
			}
		}
		fmt.Printf("fiximport: zeroed %d timestamp field(s) in %s\n", zeroed, *in)
	}

	impRVA, _ := pe.dataDir(1) // IMAGE_DIRECTORY_ENTRY_IMPORT
	patched := 0
	if impRVA == 0 {
		fmt.Printf("fiximport: no import directory in %s\n", *in)
	} else {
		impOff, err := pe.rvaToOff(impRVA)
		if err != nil {
			fatalf("%v", err)
		}
		// Each import descriptor is 20 bytes; a null descriptor terminates the list.
		for i := 0; ; i++ {
			descOff := impOff + uint32(i)*20
			if int(descOff)+20 > len(pe.data) {
				break
			}
			nameRVA := binary.LittleEndian.Uint32(pe.data[descOff+12:])
			if nameRVA == 0 {
				break // null terminator descriptor
			}
			nameOff, err := pe.rvaToOff(nameRVA)
			if err != nil {
				fatalf("import descriptor %d: %v", i, err)
			}
			name, _, err := pe.cstring(nameOff)
			if err != nil {
				fatalf("import descriptor %d: %v", i, err)
			}
			if to, ok := rename[name]; ok {
				copy(pe.data[nameOff:nameOff+uint32(len(to))], []byte(to))
				fmt.Printf("fiximport: %s: import '%s' -> '%s'\n", *in, name, to)
				patched++
			}
		}
	}

	if len(pairs) > 0 && patched == 0 {
		fatalf("no import descriptors matched any -rename pattern")
	}

	// Rename every remaining raw occurrence (e.g. the export-directory
	// module name) so no build-time file name leaks into the binary.
	for from, to := range rename {
		for start := 0; ; {
			off := bytes.Index(pe.data[start:], []byte(from))
			if off < 0 {
				break
			}
			copy(pe.data[start+off:start+off+len(from)], []byte(to))
			start += off + len(from)
		}
	}

	if err := os.WriteFile(*in, pe.data, 0o644); err != nil {
		fatalf("write %s: %v", *in, err)
	}
	fmt.Printf("fiximport: patched %d descriptor(s) in %s\n", patched, *in)
}

type multiFlag []string

func (m *multiFlag) String() string { return fmt.Sprint([]string(*m)) }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}
