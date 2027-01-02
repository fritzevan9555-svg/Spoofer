package spoof

import (
	"strings"
	"testing"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

func enumUSBReport(name, vid, pid string) *model.Report {
	return &model.Report{
		USB: []model.USBDevice{{Name: name, VendorID: vid, ProductID: pid}},
	}
}

func TestPlanEnumSpoofUSBJoin(t *testing.T) {
	in := []EnumInstanceInput{{
		Enumerator:   "USB",
		ID:           "VID_046D&PID_C543",
		Instance:     "7&33132638&0&3",
		FriendlyName: "Logitech USB Receiver",
	}}
	spoofed := enumUSBReport("USB Composite Device", "046D", "C543")
	recs := planEnumSpoof(in, nil, spoofed)
	if len(recs) != 1 {
		t.Fatalf("len = %d, want 1", len(recs))
	}
	want := enumRoot + `\USB\VID_046D&PID_C543\7&33132638&0&3\FriendlyName`
	if recs[0].KeyPath != want {
		t.Errorf("KeyPath = %q, want %q", recs[0].KeyPath, want)
	}
	if recs[0].FriendlyName != "USB Composite Device" {
		t.Errorf("FriendlyName = %q", recs[0].FriendlyName)
	}
}

func TestPlanEnumSpoofDISPLAYJoin(t *testing.T) {
	// Compute the real code the same way the driver does, then join on it.
	code, err := monCode("Samsung", monProductFor(model.Display{Manufacturer: "Samsung", ProductCode: "1234"}))
	if err != nil {
		t.Fatal(err)
	}
	in := []EnumInstanceInput{{
		Enumerator:   "DISPLAY",
		ID:           `DISPLAY\` + code,
		Instance:     "1&2&0&0000",
		FriendlyName: "Samsung 24\" Curved",
	}}
	real := &model.Report{Displays: []model.Display{{Name: "Samsung 24\" Curved", Manufacturer: "Samsung", ProductCode: "1234"}}}
	spoofed := &model.Report{Displays: []model.Display{{Name: "LG UltraGear 27GP850", Manufacturer: "LG Display", ProductCode: "5678"}}}
	recs := planEnumSpoof(in, real, spoofed)
	if len(recs) != 1 || recs[0].FriendlyName != "LG UltraGear 27GP850" {
		t.Fatalf("recs = %+v", recs)
	}
}

func TestPlanEnumSpoofHIDJoin(t *testing.T) {
	in := []EnumInstanceInput{{
		Enumerator:   "HID",
		ID:           `HID\VID_046D&PID_C543&MI_01&COL03`,
		Instance:     "7&33132638&0&0003",
		FriendlyName: "Logitech USB Receiver",
	}}
	spoofed := enumUSBReport("USB Composite Device", "046D", "C543")
	recs := planEnumSpoof(in, nil, spoofed)
	if len(recs) != 1 || recs[0].FriendlyName != "USB Composite Device" {
		t.Fatalf("recs = %+v", recs)
	}
}

func TestPlanEnumSpoofUSBNoOpAndConflict(t *testing.T) {
	in := []EnumInstanceInput{
		// Already consistent (case-insensitive) → skipped.
		{Enumerator: "USB", ID: "VID_046D&PID_C52B", Instance: "a", FriendlyName: "logitech unifying receiver"},
		// Two spoofed entries with the same VID/PID but different names →
		// ambiguous, both skipped.
		{Enumerator: "USB", ID: "VID_046D&PID_C530", Instance: "b", FriendlyName: "Old Name"},
	}
	spoofed := &model.Report{USB: []model.USBDevice{
		{Name: "Logitech Unifying Receiver", VendorID: "046D", ProductID: "C52B"},
		{Name: "First Name", VendorID: "046D", ProductID: "C530"},
		{Name: "Second Name", VendorID: "046D", ProductID: "C530"},
	}}
	recs := planEnumSpoof(in, nil, spoofed)
	if len(recs) != 0 {
		t.Fatalf("plan = %+v, want empty (no-op + conflict)", recs)
	}
}

func TestPlanEnumSpoofPCIHardwareID(t *testing.T) {
	in := []EnumInstanceInput{{
		Enumerator:   "PCI",
		ID:          `PCI\VEN_10DE&DEV_2684&SUBSYS_146210DE`,
		Instance:    "1&2&0&0000",
		FriendlyName: "NVIDIA GeForce RTX 4070",
		HardwareID:  "PCI\\VEN_10DE&DEV_2684&SUBSYS_146210DE&REV_A1\nPCI\\VEN_10DE&DEV_2684&CC_030000",
	}}
	real := &model.Report{GPU: model.GPU{Name: "NVIDIA GeForce RTX 4070"}}
	spoofed := &model.Report{GPU: model.GPU{Name: "NVIDIA GeForce RTX 4060", VendorID: "10DE", DeviceID: "2882", SubSysVendorID: "1462", SubSysDeviceID: "878C"}}
	recs := planEnumSpoof(in, real, spoofed)
	var hw string
	for _, r := range recs {
		if r.HardwareID != "" {
			hw = r.HardwareID
		}
	}
	if hw == "" {
		t.Fatalf("no HardwareID rewrite in %+v", recs)
	}
	if !strings.Contains(hw, "PCI\\VEN_10DE&DEV_2882&SUBSYS_878C1462") {
		t.Errorf("HardwareID = %q", hw)
	}
	if strings.Contains(hw, "DEV_2684") {
		t.Errorf("real DEV_ left in %q", hw)
	}
	found := false
	for _, r := range recs {
		for _, c := range enumChanges(r) {
			if c.Type == "MULTI" && strings.HasSuffix(c.Key, `\HardwareID`) {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("enumChanges missing HardwareID change: %+v", recs)
	}
}

func TestPlanEnumSpoofDeviceDesc(t *testing.T) {
	in := []EnumInstanceInput{{
		Enumerator:   "PCI",
		ID:           `PCI\VEN_10DE&DEV_2684&SUBSYS_146210DE`,
		Instance:     "1&2&0&0000",
		FriendlyName: "NVIDIA GeForce RTX 4070",
		DeviceDesc:   "NVIDIA GeForce RTX 4070",
	}}
	real := &model.Report{GPU: model.GPU{Name: "NVIDIA GeForce RTX 4070"}}
	spoofed := &model.Report{GPU: model.GPU{Name: "NVIDIA GeForce RTX 4060"}}
	recs := planEnumSpoof(in, real, spoofed)
	found := false
	for _, r := range recs {
		for _, c := range enumChanges(r) {
			if strings.HasSuffix(c.Key, `\DeviceDesc`) && c.New == "NVIDIA GeForce RTX 4060" {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("no DeviceDesc rewrite in %+v", recs)
	}
}

func TestPlanEnumSpoofPCIMatchingDeviceID(t *testing.T) {
	in := []EnumInstanceInput{{
		Enumerator:      "PCI",
		ID:              `PCI\VEN_10DE&DEV_2684&SUBSYS_146210DE`,
		Instance:        "1&2&0&0000",
		FriendlyName:    "NVIDIA GeForce RTX 4070",
		MatchingDeviceID: `PCI\VEN_10DE&DEV_2684&SUBSYS_146210DE&REV_A1`,
	}}
	real := &model.Report{GPU: model.GPU{Name: "NVIDIA GeForce RTX 4070"}}
	spoofed := &model.Report{GPU: model.GPU{Name: "NVIDIA GeForce RTX 4060", VendorID: "10DE", DeviceID: "2882", SubSysVendorID: "1462", SubSysDeviceID: "878C"}}
	recs := planEnumSpoof(in, real, spoofed)
	var md string
	for _, r := range recs {
		if r.MatchingDeviceID != "" {
			md = r.MatchingDeviceID
		}
	}
	if md == "" {
		t.Fatalf("no MatchingDeviceID rewrite in %+v", recs)
	}
	if !strings.Contains(md, "VEN_10DE&DEV_2882&SUBSYS_878C1462") {
		t.Errorf("MatchingDeviceID = %q", md)
	}
	if strings.Contains(md, "DEV_2684") {
		t.Errorf("real DEV_ left in %q", md)
	}
	found := false
	for _, r := range recs {
		for _, c := range enumChanges(r) {
			if c.Type == "SZ" && strings.HasSuffix(c.Key, `\MatchingDeviceId`) {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("enumChanges missing MatchingDeviceId change: %+v", recs)
	}
}

func TestPlanEnumSpoofDiskMatchingDeviceID(t *testing.T) {
	in := []EnumInstanceInput{{
		Enumerator:      "SCSI",
		ID:              `SCSI\Disk&Ven_SAMSUNG&Prod_SSD_980_1TB`,
		Instance:        "1&0&0&0",
		FriendlyName:    "Samsung SSD 980 1TB",
		MatchingDeviceID: `SCSI\Disk&Ven_SAMSUNG&Prod_SSD_980_1TB&Rev_1.0`,
	}}
	real := &model.Report{Storage: model.Storage{Drives: []model.Drive{{Model: "Samsung SSD 980 1TB"}}}}
	spoofed := &model.Report{Storage: model.Storage{Drives: []model.Drive{{Model: "WD Blue SN570 1TB"}}}}
	recs := planEnumSpoof(in, real, spoofed)
	var md string
	for _, r := range recs {
		if r.MatchingDeviceID != "" {
			md = r.MatchingDeviceID
		}
	}
	if md == "" {
		t.Fatalf("no MatchingDeviceID rewrite in %+v", recs)
	}
	if !strings.Contains(md, "Prod_WD_BLUE_SN570_1TB") && !strings.Contains(md, "PROD_WD_BLUE_SN570_1TB") {
		t.Errorf("MatchingDeviceID = %q", md)
	}
	if strings.Contains(md, "Prod_SSD_980") || strings.Contains(md, "PROD_SSD_980") {
		t.Errorf("real Prod_ left in %q", md)
	}
}

func TestPlanEnumSpoofDiskHardwareID(t *testing.T) {
	in := []EnumInstanceInput{{
		Enumerator:   "SCSI",
		ID:           `SCSI\Disk&Ven_SAMSUNG&Prod_SSD_980_1TB`,
		Instance:     "1&0&0&0",
		FriendlyName: "Samsung SSD 980 1TB",
		HardwareID:   "SCSI\\\\Disk&Ven_SAMSUNG&Prod_SSD_980_1TB&Rev_1.0\\nSCSI\\\\Disk&Ven_SAMSUNG&Prod_SSD_980_1TB",
	}}
	real := &model.Report{Storage: model.Storage{Drives: []model.Drive{{Model: "Samsung SSD 980 1TB"}}}}
	spoofed := &model.Report{Storage: model.Storage{Drives: []model.Drive{{Model: "WD Blue SN570 1TB"}}}}
	recs := planEnumSpoof(in, real, spoofed)
	var hw string
	for _, r := range recs {
		if r.HardwareID != "" {
			hw = r.HardwareID
		}
	}
	if hw == "" {
		t.Fatalf("no HardwareID rewrite in %+v", recs)
	}
	if !strings.Contains(hw, "PROD_WD_BLUE_SN570_1TB") {
		t.Errorf("HardwareID = %q", hw)
	}
	if strings.Contains(hw, "PROD_SSD_980") {
		t.Errorf("real Prod_ left in %q", hw)
	}
}

func TestPlanEnumSpoofDiskVerifiedJoin(t *testing.T) {
	in := []EnumInstanceInput{{
		Enumerator:   "SCSI",
		ID:           "Disk&Ven_NVMe&Prod_Samsung_SSD_970_EVO",
		Instance:     "4&2f75056&0&000000",
		FriendlyName: "Samsung SSD 970 EVO",
	}}
	real := &model.Report{Storage: model.Storage{Drives: []model.Drive{{Model: "Samsung SSD 970 EVO"}}}}
	spoofed := &model.Report{Storage: model.Storage{Drives: []model.Drive{{Model: "Spoofer NVMe 990 Pro"}}}}
	recs := planEnumSpoof(in, real, spoofed)
	if len(recs) != 1 || recs[0].FriendlyName != "Spoofer NVMe 990 Pro" {
		t.Fatalf("plan = %+v, want the spoofed model", recs)
	}
}

func TestPlanEnumSpoofDiskGuards(t *testing.T) {
	in := []EnumInstanceInput{{
		Enumerator:   "USBSTOR",
		ID:           "Disk&Ven_SanDisk&Prod_Ultra&4C5300J30X230123&0",
		Instance:     "5&1a2b3c4d&0",
		FriendlyName: "SanDisk Ultra",
	}}
	realOne := &model.Report{Storage: model.Storage{Drives: []model.Drive{{Model: "SanDisk Ultra"}}}}
	spoofedOne := &model.Report{Storage: model.Storage{Drives: []model.Drive{{Model: "New Disk"}}}}

	// Count mismatch (wholesale list replacement) → skip.
	spoofedTwo := &model.Report{Storage: model.Storage{Drives: []model.Drive{
		{Model: "New Disk A"}, {Model: "New Disk B"},
	}}}
	if recs := planEnumSpoof(in, realOne, spoofedTwo); len(recs) != 0 {
		t.Errorf("count mismatch: plan = %+v, want empty", recs)
	}
	// FriendlyName verifies against no real drive → skip.
	other := &model.Report{Storage: model.Storage{Drives: []model.Drive{{Model: "Western Digital Blue"}}}}
	if recs := planEnumSpoof(in, other, spoofedOne); len(recs) != 0 {
		t.Errorf("unverified FriendlyName: plan = %+v, want empty", recs)
	}
	// Two real drives share the model → ambiguous position, skip.
	dupe := &model.Report{Storage: model.Storage{Drives: []model.Drive{
		{Model: "SanDisk Ultra"}, {Model: "SanDisk Ultra"},
	}}}
	spoofedDupe := &model.Report{Storage: model.Storage{Drives: []model.Drive{
		{Model: "New A"}, {Model: "New B"},
	}}}
	if recs := planEnumSpoof(in, dupe, spoofedDupe); len(recs) != 0 {
		t.Errorf("ambiguous model: plan = %+v, want empty", recs)
	}
	// Spoofed model unchanged → no-op, skip.
	same := &model.Report{Storage: model.Storage{Drives: []model.Drive{{Model: "sandisk ultra"}}}}
	if recs := planEnumSpoof(in, realOne, same); len(recs) != 0 {
		t.Errorf("no-op: plan = %+v, want empty", recs)
	}
	// Nil real report → disk join cannot verify, skip.
	if recs := planEnumSpoof(in, nil, spoofedOne); len(recs) != 0 {
		t.Errorf("nil real report: plan = %+v, want empty", recs)
	}
}

func TestPlanEnumSpoofSortedAndNilSafe(t *testing.T) {
	in := []EnumInstanceInput{
		{Enumerator: "USB", ID: "VID_046D&PID_C543", Instance: "z", FriendlyName: "Old Z"},
		{Enumerator: "USB", ID: "VID_046D&PID_C543", Instance: "a", FriendlyName: "Old A"},
		{Enumerator: "", ID: "x", Instance: "y"},                    // incomplete → skipped
		{Enumerator: "HID", ID: "VID_045E&PID_0918", Instance: "b"}, // not walked
	}
	spoofed := enumUSBReport("New Name", "046D", "C543")
	recs := planEnumSpoof(in, nil, spoofed)
	if len(recs) != 2 {
		t.Fatalf("len = %d, want 2", len(recs))
	}
	if recs[0].KeyPath >= recs[1].KeyPath {
		t.Errorf("records not sorted: %q then %q", recs[0].KeyPath, recs[1].KeyPath)
	}
	if !strings.HasSuffix(recs[0].KeyPath, `\a\FriendlyName`) {
		t.Errorf("expected instance a first, got %q", recs[0].KeyPath)
	}
	if recs := planEnumSpoof(in, nil, nil); recs != nil {
		t.Errorf("nil spoofed report: len = %d, want nil", len(recs))
	}
}

func TestParseEnumVIDPID(t *testing.T) {
	cases := []struct {
		id       string
		vid, pid string
		ok       bool
	}{
		{"VID_046D&PID_C543", "046D", "C543", true},
		{"vid_046d&pid_c543&rev_0100", "046D", "C543", true},
		{"VID_046D&PID_C543&REV_0100", "046D", "C543", true},
		{"VID_046D", "", "", false},
		{"Disk&Ven_NVMe&Prod_X", "", "", false},
	}
	for _, c := range cases {
		vid, pid, ok := parseEnumVIDPID(c.id)
		if ok != c.ok || vid != c.vid || pid != c.pid {
			t.Errorf("parseEnumVIDPID(%q) = %q,%q,%v; want %q,%q,%v", c.id, vid, pid, ok, c.vid, c.pid, c.ok)
		}
	}
}

// fakeEnumBackend embeds the verify fake and adds the optional enumPlanner
// hook, so the engine wiring can be tested on any platform.
type fakeEnumBackend struct {
	fakeVerifyBackend
	applyCalls, dryRunCalls int
	lastWrite               bool
}

func (f *fakeEnumBackend) planEnum(real, spoofed *model.Report, st *State, write bool) ([]Change, []string) {
	f.lastWrite = write
	if write {
		f.applyCalls++
		if st != nil {
			st.EnumSpoofed = []EnumRecord{{KeyPath: enumRoot + `\USB\VID_046D&PID_C543\a\FriendlyName`, FriendlyName: "New"}}
		}
	} else {
		f.dryRunCalls++
	}
	return []Change{{Target: "registry", Key: enumRoot + `\USB\VID_046D&PID_C543\a\FriendlyName`, Type: "SZ", New: "New"}}, nil
}

func TestEngineInvokesEnumPlanner(t *testing.T) {
	dir := t.TempDir()
	fb := &fakeEnumBackend{}
	e := &Engine{StateDir: dir, backend: fb}
	res, err := e.Apply(&model.Report{}, &Profile{Name: "enum", Enabled: true})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if fb.applyCalls != 1 || !fb.lastWrite {
		t.Errorf("Apply did not invoke the enum planner in write mode (calls = %d)", fb.applyCalls)
	}
	var sawEnum bool
	for _, c := range res.Changes {
		if strings.HasPrefix(c.Key, enumRoot) {
			sawEnum = true
		}
	}
	if !sawEnum {
		t.Error("Apply result missing the enum change")
	}
	st, err := e.LoadState()
	if err != nil || st == nil {
		t.Fatalf("LoadState: %v", err)
	}
	if len(st.EnumSpoofed) != 1 {
		t.Errorf("EnumSpoofed not persisted: %+v", st.EnumSpoofed)
	}

	// Dry run: planner invoked read-only, no state written.
	dir2 := t.TempDir()
	fb2 := &fakeEnumBackend{}
	e2 := &Engine{StateDir: dir2, backend: fb2}
	if _, err := e2.DryRun(&model.Report{}, &Profile{Name: "enum", Enabled: true}); err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if fb2.dryRunCalls != 1 || fb2.lastWrite {
		t.Error("DryRun did not invoke the enum planner in read-only mode")
	}
	if st, err := e2.LoadState(); err != nil || st != nil {
		t.Errorf("DryRun wrote state (st = %v, err = %v)", st, err)
	}
}

func TestEnumChangesShape(t *testing.T) {
	ch := enumChanges(EnumRecord{KeyPath: `HKLM\X\FriendlyName`, FriendlyName: "New"})
	if len(ch) != 1 {
		t.Fatalf("len = %d, want 1", len(ch))
	}
	if ch[0].Target != "registry" || ch[0].Type != "SZ" || ch[0].Key != `HKLM\X\FriendlyName` || ch[0].New != "New" {
		t.Errorf("change = %+v", ch[0])
	}
}
