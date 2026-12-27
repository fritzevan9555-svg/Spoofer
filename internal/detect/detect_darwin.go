//go:build darwin

package detect

import (
	"os/exec"
	"strings"

	"github.com/fritzevan9555-svg/msfirmware/internal/model"
)

type darwinDetector struct{}

func newDetector() Detector            { return &darwinDetector{} }
func (d *darwinDetector) Name() string { return "darwin" }

func (d *darwinDetector) Detect() (*model.Report, error) {
	r := baseReport()
	detectDarwinCPU(r)
	detectDarwinGPU(r)
	detectDarwinRAM(r)
	detectDarwinStorage(r)
	detectDarwinNetwork(r)
	detectDarwinDisplays(r)
	detectDarwinAudio(r)
	detectDarwinUSB(r)
	detectDarwinIdentifiers(r)
	return r, nil
}

func runCmd(name string, args ...string) string {
	ctx, cancel := contextTimeout()
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return string(out)
}

// sysctlVal reads a sysctl value, stripping the "key: " prefix sysctl prints.
func sysctlVal(key string) string {
	out := strings.TrimSpace(runCmd("/usr/sbin/sysctl", key))
	if idx := strings.Index(out, ": "); idx >= 0 {
		return out[idx+2:]
	}
	return out
}

func detectDarwinCPU(r *model.Report) {
	r.CPU = model.CPU{
		Model:             sysctlVal("machdep.cpu.brand_string"),
		Vendor:            sysctlVal("machdep.cpu.vendor"),
		CoresPerSocket:    parseInt(sysctlVal("machdep.cpu.core_count")),
		LogicalProcessors: parseInt(sysctlVal("machdep.cpu.thread_count")),
		CacheLineBytes:    parseInt(sysctlVal("machdep.cpu.cache.linesize")),
		L3CacheKB:         float64(parseInt(sysctlVal("machdep.cpu.cache.size"))),
		Sockets:           1,
		ThreadsPerCore:    1,
		Features:          strings.Fields(sysctlVal("machdep.cpu.features")),
	}
	if r.CPU.Model == "" {
		r.CPU.Model = "Apple Silicon"
		r.CPU.Vendor = "Apple"
	}
	if r.CPU.Sockets == 0 {
		r.CPU.Sockets = 1
	}
	if r.CPU.LogicalProcessors > 0 && r.CPU.CoresPerSocket > 0 {
		r.CPU.ThreadsPerCore = r.CPU.LogicalProcessors / r.CPU.CoresPerSocket
		if r.CPU.ThreadsPerCore == 0 {
			r.CPU.ThreadsPerCore = 1
		}
	}
}

func detectDarwinGPU(r *model.Report) {
	out := runCmd("/usr/sbin/system_profiler", "SPDisplaysDataType", "-json")
	name := firstNonEmpty(extractJSONString(out, "sppci_model"), extractJSONString(out, "_name"))
	vendor := extractJSONString(out, "spdisplays_vendor")
	if idx := strings.LastIndex(vendor, "_"); idx >= 0 {
		vendor = vendor[idx+1:]
	}
	r.GPU = model.GPU{
		Name:       name,
		Vendor:     vendor,
		MemoryType: "Unified",
	}
	// Apple Silicon shares system memory; report it as the GPU memory pool.
	if total := parseInt64(sysctlVal("hw.memsize")); total > 0 {
		r.GPU.MemoryMB = int(total / (1024 * 1024))
	}
}

func detectDarwinRAM(r *model.Report) {
	total := parseInt64(sysctlVal("hw.memsize"))
	r.RAM.TotalGB = float64(total) / (1024 * 1024 * 1024)
	r.RAM.Type = "LPDDR5"
	r.RAM.FormFactor = "Soldered"
	r.RAM.Modules = []model.MemoryModule{{
		DeviceLocator: "JCPM",
		CapacityGB:    r.RAM.TotalGB,
		Manufacturer:  "Apple",
	}}
}

func detectDarwinStorage(r *model.Report) {
	out := runCmd("/usr/sbin/system_profiler", "SPNVMeDataType", "-json")
	name := extractJSONString(out, "_name")
	modelName := firstNonEmpty(extractJSONString(out, "device_model"), name)
	serial := extractJSONString(out, "device_serial")
	revision := extractJSONString(out, "device_revision")
	capBytes := parseInt64(extractJSONString(out, "size_in_bytes"))
	r.Storage.Drives = append(r.Storage.Drives, model.Drive{
		Name:         name,
		Model:        modelName,
		Serial:       serial,
		Firmware:     revision,
		Interface:    "NVMe",
		MediaType:    "NVMe SSD",
		CapacityGB:   float64(capBytes) / (1024 * 1024 * 1024),
		Health:       "Healthy",
		SmartEnabled: true,
	})
}

func detectDarwinNetwork(r *model.Report) {
	mac := strings.TrimSpace(runCmd("/sbin/ifconfig", "en0"))
	for _, line := range strings.Split(mac, "\n") {
		if strings.Contains(line, "ether") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				r.Network.Adapters = append(r.Network.Adapters, model.Adapter{
					Name:        "Wi-Fi",
					AdapterType: "Wi-Fi",
					MAC:         normalizeMACEther(fields[1]),
					Status:      "Up",
				})
			}
		}
	}
}

func normalizeMACEther(s string) string {
	return strings.ToUpper(strings.ReplaceAll(s, ":", "-"))
}

func detectDarwinDisplays(r *model.Report) {
	out := runCmd("/usr/sbin/system_profiler", "SPDisplaysDataType", "-json")
	res := extractJSONString(out, "_spdisplays_resolution")
	if res != "" {
		r.Displays = append(r.Displays, model.Display{
			Name:       "Built-in Display",
			Resolution: res,
		})
	}
}

func detectDarwinAudio(r *model.Report) {
	out := runCmd("/usr/sbin/system_profiler", "SPAudioDataType", "-json")
	parts := strings.Split(out, `"_name" : "`)
	for _, part := range parts[1:] { // parts[0] is the JSON prefix before the first _name
		end := strings.Index(part, `"`)
		if end <= 0 {
			continue
		}
		name := strings.TrimSpace(part[:end])
		if name == "" || name == "coreaudio_device" {
			continue
		}
		dtype := "playback"
		if strings.Contains(strings.ToLower(name), "microphone") || strings.Contains(strings.ToLower(name), "input") {
			dtype = "capture"
		}
		r.Audio = append(r.Audio, model.Audio{Name: name, DeviceType: dtype})
	}
}

func detectDarwinUSB(r *model.Report) {
	out := runCmd("/usr/sbin/system_profiler", "USBDataType", "-json")
	parts := strings.Split(out, `"_name" : "`)
	for _, line := range parts[1:] { // parts[0] is the JSON prefix before the first _name
		end := strings.Index(line, `"`)
		if end <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:end])
		if name != "" && name != "USB" && !strings.Contains(name, "Root Hub") && !strings.Contains(name, "Bus") {
			r.USB = append(r.USB, model.USBDevice{Name: name, Class: "USB"})
		}
	}
}

func detectDarwinIdentifiers(r *model.Report) {
	if out, err := exec.Command("/bin/scutil", "--get", "ComputerName").Output(); err == nil {
		s := string(out)
		if idx := strings.Index(s, ":"); idx >= 0 {
			r.Identifiers.ComputerName = strings.TrimSpace(s[idx+1:])
		}
	}
	// IOPlatformUUID via ioreg
	out := runCmd("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	uuid := extractJSONString(out, "IOPlatformUUID")
	if uuid != "" {
		r.Identifiers.ComputerSystemUUID = strings.Trim(uuid, "\"")
	}
	r.Identifiers.MachineGUID = r.Identifiers.ComputerSystemUUID
}
