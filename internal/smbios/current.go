package smbios

import "encoding/binary"

// CurrentValues extracts the firmware identity the tables currently carry:
// the Type 0/1/2/3/4/17 fields that PlanPatches can rewrite, in the same
// Values form the planner consumes. Fields the tables do not carry (string
// index 0, or a structure shorter than the field) come back empty, which is
// also how the planner interprets them — so CurrentValues(table) is exactly
// what a zero-patch plan would carry.
//
// The engine uses it two ways: to report old→new diffs for the fields a plan
// touches, and to read the patched tables back during verify.
func CurrentValues(table []byte) (Values, error) {
	structs, err := ParseTable(table)
	if err != nil {
		return Values{}, err
	}
	var v Values
	for _, st := range structs {
		switch st.Type {
		case TypeSystem:
			v.SystemManufacturer = fieldString(st, sysManufacturer)
			v.SystemProduct = fieldString(st, sysProduct)
			v.SystemVersion = fieldString(st, sysVersion)
			v.SystemSerial = fieldString(st, sysSerial)
			if len(st.Formatted) >= sysUUID+16 {
				v.SystemUUID = FormatUUID(st.Formatted[sysUUID : sysUUID+16])
			}
			if st.Length > sysFamily {
				v.SystemSKU = fieldString(st, sysSKU)
				v.SystemFamily = fieldString(st, sysFamily)
			}
		case TypeBaseboard:
			v.BoardManufacturer = fieldString(st, bbManufacturer)
			v.BoardProduct = fieldString(st, bbProduct)
			v.BoardVersion = fieldString(st, bbVersion)
			v.BoardSerial = fieldString(st, bbSerial)
			if st.Length > bbAssetTag {
				v.BoardAssetTag = fieldString(st, bbAssetTag)
			}
		case TypeBIOS:
			v.BIOSVendor = fieldString(st, biosVendor)
			v.BIOSVersion = fieldString(st, biosVersion)
		case TypeChassis:
			v.ChassisManufacturer = fieldString(st, chassisManufacturer)
			v.ChassisVersion = fieldString(st, chassisVersion)
			v.ChassisSerial = fieldString(st, chassisSerial)
			if st.Length > chassisAssetTag {
				v.ChassisAssetTag = fieldString(st, chassisAssetTag)
			}
		case TypeProcessor:
			v.ProcessorManufacturer = fieldString(st, procManufacturer)
			v.ProcessorVersion = fieldString(st, procVersion)
			if st.Length > procPartNumber {
				v.ProcessorSerial = fieldString(st, procSerial)
				v.ProcessorAssetTag = fieldString(st, procAssetTag)
				v.ProcessorPartNumber = fieldString(st, procPartNumber)
			}
			v.ProcessorMaxSpeedMHz = fieldU16(st, procMaxSpeed)
			v.ProcessorSpeedMHz = fieldU16(st, procCurrentSpeed)
			if len(st.Formatted) > procThreadCount {
				v.ProcessorCoreCount = fieldCount(st, procCoreCount, procCoreCount2)
				tc := fieldCount(st, procThreadCount, procThreadCount2)
				if tc == 0 {
					tc = fieldU16(st, procThreadEnabled2)
				}
				v.ProcessorThreadCount = tc
			}
		case TypeMemoryDevice:
			if memoryPopulated(st) {
				dev := MemoryDevice{
					Manufacturer: fieldString(st, memManufacturer),
				}
				if st.Length > memPartNumber {
					dev.Serial = fieldString(st, memSerial)
					dev.AssetTag = fieldString(st, memAssetTag)
					dev.PartNumber = fieldString(st, memPartNumber)
				}
				v.MemoryDevices = append(v.MemoryDevices, dev)
			}
		}
	}
	return v, nil
}

// fieldU16 reads a little-endian 16-bit field at formatted-area offset off.
func fieldU16(st *Structure, off int) int {
	if off+2 > len(st.Formatted) {
		return 0
	}
	return int(binary.LittleEndian.Uint16(st.Formatted[off : off+2]))
}

// fieldCount reads a byte count field and, when it holds 0xFF, the extended
// 16-bit companion at extOff if the structure is long enough.
func fieldCount(st *Structure, off, extOff int) int {
	if off >= len(st.Formatted) {
		return 0
	}
	b := int(st.Formatted[off])
	if b == 0xFF && extOff+2 <= len(st.Formatted) {
		return fieldU16(st, extOff)
	}
	return b
}

// fieldString reads the string index byte at formatted-area offset off and
// returns the referenced string ("" when the field is absent or empty).
func fieldString(st *Structure, off int) string {
	if off >= len(st.Formatted) {
		return ""
	}
	s, _ := st.String(int(st.Formatted[off]))
	return s
}
