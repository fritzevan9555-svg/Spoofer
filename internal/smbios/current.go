package smbios

// CurrentValues extracts the firmware identity the tables currently carry:
// the Type 0/1/2 fields that PlanPatches can rewrite, in the same Values form
// the planner consumes. Fields the tables do not carry (string index 0, or a
// structure shorter than the field) come back empty, which is also how the
// planner interprets them — so CurrentValues(table) is exactly what a
// zero-patch plan would carry.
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
		}
	}
	return v, nil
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
