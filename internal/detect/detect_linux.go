//go:build linux

package detect

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

type linuxDetector struct{}

func newDetector() Detector           { return &linuxDetector{} }
func (d *linuxDetector) Name() string { return "linux-sysfs" }

func readFirstLine(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(data))
	if i := strings.IndexAny(s, "\n"); i >= 0 {
		s = s[:i]
	}
	return s
}

func (d *linuxDetector) Detect() (*model.Report, error) {
	r := baseReport()
	detectLinuxCPU(r)
	detectLinuxGPU(r)
	detectLinuxRAM(r)
	detectLinuxStorage(r)
	detectLinuxNetwork(r)
	detectLinuxUSB(r)
	detectLinuxIdentifiers(r)
	return r, nil
}

func detectLinuxCPU(r *model.Report) {
	cpuinfo, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return
	}
	lines := strings.Split(string(cpuinfo), "\n")
	seen := map[string]bool{}
	cores := 0
	for _, line := range lines {
		kv := strings.SplitN(line, ":", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.TrimSpace(kv[0])
		val := strings.TrimSpace(kv[1])
		switch key {
		case "model name":
			if r.CPU.Model == "" {
				r.CPU.Model = val
			}
		case "vendor_id":
			if r.CPU.Vendor == "" {
				r.CPU.Vendor = val
			}
		case "cpu MHz":
			if r.CPU.BaseClockMHz == 0 {
				r.CPU.BaseClockMHz = parseFloat(val)
			}
		case "cache_size":
			if r.CPU.L2CacheKB == 0 {
				r.CPU.L2CacheKB = parseFloat(val)
			}
		case "physical id":
			if !seen[val] {
				seen[val] = true
			}
		case "core id":
			cores++
		case "flags":
			r.CPU.Flags = strings.Fields(val)
		}
	}
	r.CPU.Sockets = len(seen)
	if r.CPU.Sockets == 0 {
		r.CPU.Sockets = 1
	}
	r.CPU.CoresPerSocket = cores / r.CPU.Sockets
	r.CPU.LogicalProcessors = countProc("processor")
	r.CPU.ThreadsPerCore = 1
	if r.CPU.LogicalProcessors > 0 && r.CPU.CoresPerSocket > 0 {
		r.CPU.ThreadsPerCore = r.CPU.LogicalProcessors / (r.CPU.CoresPerSocket * r.CPU.Sockets)
	}
	if r.CPU.Model == "" {
		r.CPU.Model = readFirstLine("/sys/devices/cpu/max_freq_khz")
	}
}

func countProc(prefix string) int {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return 0
	}
	count := 0
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, prefix+":") {
			count++
		}
	}
	return count
}

func parseFloat(s string) float64 {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0
	}
	return f
}

func detectLinuxGPU(r *model.Report) {
	// Try /sys class drm
	entries, _ := filepath.Glob("/sys/class/drm/card*/device/vendor")
	for _, e := range entries {
		vendorID := strings.TrimSpace(readFirstLine(e))
		device := strings.TrimSpace(readFirstLine(strings.Replace(e, "vendor", "device", 1)))
		r.GPU = model.GPU{
			VendorID: vendorID,
			DeviceID: device,
			Name:     gpuNameFromIDs(vendorID, device),
		}
		if mem := readFirstLine(strings.Replace(e, "vendor", "mem_info_vram_total", 1)); mem != "" {
			r.GPU.MemoryMB = parseInt(mem) / (1024 * 1024)
		}
		break
	}
}

func gpuNameFromIDs(vendorID, deviceID string) string {
	switch strings.ToLower(vendorID) {
	case "0x10de":
		return "NVIDIA GPU " + deviceID
	case "0x1002":
		return "AMD GPU " + deviceID
	case "0x8086":
		return "Intel GPU " + deviceID
	default:
		return "GPU " + vendorID + ":" + deviceID
	}
}

func detectLinuxRAM(r *model.Report) {
	meminfo, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(meminfo), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			kb := parseInt(strings.TrimPrefix(line, "MemTotal:"))
			r.RAM.TotalGB = float64(kb) / (1024 * 1024)
		}
	}
	r.RAM.Type = "DDR"
	r.RAM.FormFactor = "DIMM"
	// Try DMI memory devices
	entries, _ := filepath.Glob("/sys/devices/virtual/dmi/id/*")
	_ = entries
}

func detectLinuxStorage(r *model.Report) {
	entries, _ := filepath.Glob("/sys/block/*/device/model")
	for _, e := range entries {
		name := filepath.Base(filepath.Dir(filepath.Dir(e)))
		modelName := strings.TrimSpace(readFirstLine(e))
		serial := strings.TrimSpace(readFirstLine(filepath.Join(filepath.Dir(filepath.Dir(e)), "device", "serial")))
		sizeStr := readFirstLine(filepath.Join("/sys/block", name, "size"))
		sizeBytes := parseInt64(sizeStr) * 512
		removable := readFirstLine(filepath.Join("/sys/block", name, "removable"))
		r.Storage.Drives = append(r.Storage.Drives, model.Drive{
			Name:       name,
			Model:      modelName,
			Serial:     serial,
			Interface:  inferLinuxInterface(name),
			MediaType:  "SSD",
			CapacityGB: float64(sizeBytes) / (1024 * 1024 * 1024),
			IsExternal: removable == "1",
			Health:     "Healthy",
		})
	}
}

func inferLinuxInterface(blockName string) string {
	if strings.HasPrefix(blockName, "nvme") {
		return "NVMe"
	}
	if strings.HasPrefix(blockName, "sd") {
		return "SATA/SCSI"
	}
	if strings.HasPrefix(blockName, "mmc") || strings.HasPrefix(blockName, "md") {
		return "eMMC/RAID"
	}
	return "Unknown"
}

func detectLinuxNetwork(r *model.Report) {
	entries, _ := filepath.Glob("/sys/class/net/*")
	for _, e := range entries {
		name := filepath.Base(e)
		if name == "lo" {
			continue
		}
		mac := strings.TrimSpace(readFirstLine(filepath.Join(e, "address")))
		speed := parseInt(readFirstLine(filepath.Join(e, "speed")))
		atype := "Ethernet"
		if strings.Contains(name, "wl") {
			atype = "Wi-Fi"
		}
		r.Network.Adapters = append(r.Network.Adapters, model.Adapter{
			Name:          name,
			AdapterType:   atype,
			MAC:           mac,
			LinkSpeedMbps: speed,
			Status:        "Up",
		})
	}
}

func detectLinuxUSB(r *model.Report) {
	entries, _ := filepath.Glob("/sys/bus/usb/devices/*/idVendor")
	for _, e := range entries {
		dir := filepath.Dir(e)
		vid := strings.TrimSpace(readFirstLine(e))
		pid := strings.TrimSpace(readFirstLine(filepath.Join(dir, "idProduct")))
		prod := strings.TrimSpace(readFirstLine(filepath.Join(dir, "product")))
		serial := strings.TrimSpace(readFirstLine(filepath.Join(dir, "serial")))
		if vid == "" {
			continue
		}
		r.USB = append(r.USB, model.USBDevice{
			Name:      prod,
			VendorID:  vid,
			ProductID: pid,
			Serial:    serial,
			Class:     "USB",
		})
	}
}

func detectLinuxIdentifiers(r *model.Report) {
	r.Identifiers.ComputerName = readFirstLine("/proc/sys/kernel/hostname")
	r.Identifiers.MachineGUID = readFirstLine("/etc/machine-id")
	r.Identifiers.ComputerSystemUUID = readFirstLine("/sys/class/dmi/id/product_uuid")
	r.Identifiers.ProductID = readFirstLine("/sys/class/dmi/id/product_name")
	r.Identifiers.OSBuild = readFirstLine("/etc/os-release")
}
