package inventory

import (
	"encoding/json"
	"strconv"
	"strings"
)

// macOS readers, pure so tests run them on fixture output on any OS.

// SystemProfilerTypes are the system_profiler data types the inventory reads, at detail level
// mini, which leaves out serial numbers and other personal information to begin with.
var SystemProfilerTypes = []string{
	"-json", "-detailLevel", "mini",
	"SPHardwareDataType", "SPMemoryDataType", "SPDisplaysDataType", "SPNVMeDataType", "SPSerialATADataType",
}

// macFacts is what system_profiler tells: only the named fields are decoded, so a serial number or
// UUID in the output never reaches the inventory.
type macFacts struct {
	SystemModel string
	MemoryType  string
	MemorySpeed uint32
	GPUs        []GPU
	Drives      []Drive
}

type spDrive struct {
	Name        string `json:"_name"`
	Model       string `json:"device_model"`
	SizeInBytes uint64 `json:"size_in_bytes"`
	Medium      string `json:"spsata_medium_type"`
}

type spDriveGroup struct {
	Items []spDrive `json:"_items"`
}

func parseSystemProfiler(data []byte) macFacts {
	var doc struct {
		Hardware []struct {
			MachineName string `json:"machine_name"`
		} `json:"SPHardwareDataType"`
		Memory []struct {
			Type  string `json:"dimm_type"`
			Speed string `json:"dimm_speed"`
			Items []struct {
				Type  string `json:"dimm_type"`
				Speed string `json:"dimm_speed"`
			} `json:"_items"`
		} `json:"SPMemoryDataType"`
		Displays []struct {
			Name   string `json:"_name"`
			Model  string `json:"sppci_model"`
			Vendor string `json:"spdisplays_vendor"`
			VRAM   string `json:"spdisplays_vram"`
			Type   string `json:"sppci_device_type"`
		} `json:"SPDisplaysDataType"`
		NVMe []spDriveGroup `json:"SPNVMeDataType"`
		SATA []spDriveGroup `json:"SPSerialATADataType"`
	}
	var f macFacts
	if json.Unmarshal(data, &doc) != nil {
		return f
	}
	for _, h := range doc.Hardware {
		if m := clean(h.MachineName); m != "" {
			f.SystemModel = m
		}
	}
	for _, m := range doc.Memory {
		// Apple silicon has one entry with the type; Intel Macs list modules under _items.
		if t := clean(m.Type); t != "" {
			f.MemoryType = t
		}
		f.MemorySpeed = max(f.MemorySpeed, mtPerSecond(m.Speed))
		for _, it := range m.Items {
			if t := clean(it.Type); t != "" && f.MemoryType == "" {
				f.MemoryType = t
			}
			f.MemorySpeed = max(f.MemorySpeed, mtPerSecond(it.Speed))
		}
	}
	for _, d := range doc.Displays {
		if d.Type != "" && d.Type != "spdisplays_gpu" {
			continue
		}
		name := clean(d.Model)
		if name == "" {
			name = clean(d.Name)
		}
		if name == "" {
			continue
		}
		f.GPUs = append(f.GPUs, GPU{Name: name, Vendor: macGPUVendor(d.Vendor, name), MemoryTotal: vramBytes(d.VRAM)})
	}
	for _, g := range doc.NVMe {
		for _, it := range g.Items {
			f.Drives = append(f.Drives, macDrive(it, "nvme"))
		}
	}
	for _, g := range doc.SATA {
		for _, it := range g.Items {
			kind := ""
			switch it.Medium {
			case "Solid State":
				kind = "ssd"
			case "Rotational":
				kind = "hdd"
			}
			f.Drives = append(f.Drives, macDrive(it, kind))
		}
	}
	return f
}

func macDrive(d spDrive, kind string) Drive {
	model := clean(d.Model)
	if model == "" {
		model = clean(d.Name)
	}
	return Drive{Model: model, SizeBytes: d.SizeInBytes, Kind: kind}
}

// macGPUVendor reads "sppci_vendor_Apple" or "Intel" style vendor values.
func macGPUVendor(vendor, name string) string {
	v := strings.TrimPrefix(vendor, "sppci_vendor_")
	switch l := strings.ToLower(v); {
	case strings.Contains(l, "apple"):
		return "Apple"
	case strings.Contains(l, "intel"):
		return "Intel"
	case strings.Contains(l, "amd"), strings.Contains(l, "ati"):
		return "AMD"
	case strings.Contains(l, "nvidia"):
		return "NVIDIA"
	}
	return cpuVendor("", name)
}

// mtPerSecond reads "6400 MT/s" or "2667 MHz" (system_profiler's DDR speed is the transfer rate).
func mtPerSecond(s string) uint32 {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0
	}
	n, err := strconv.ParseUint(fields[0], 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// vramBytes reads "8 GB" or "1536 MB". Apple silicon shares memory and gives none.
func vramBytes(s string) uint64 {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return 0
	}
	n, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0
	}
	switch fields[1] {
	case "GB":
		return n << 30
	case "MB":
		return n << 20
	}
	return 0
}

// parseHardwarePorts reads `networksetup -listallhardwareports`: each port's name and device.
// Ethernet Address lines are skipped. Only devices in keep are listed (the connected ones), so the
// many idle Thunderbolt and adapter ports macOS lists do not crowd the page.
func parseHardwarePorts(out string, keep func(device string) bool) []Interface {
	var ifaces []Interface
	port := ""
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "Hardware Port":
			port = value
		case "Device":
			if value == "" || port == "" || (keep != nil && !keep(value)) {
				port = ""
				continue
			}
			kind := "other"
			switch l := strings.ToLower(port); {
			case l == "wi-fi" || l == "airport":
				kind = "wifi"
			case strings.Contains(l, "ethernet") || strings.HasPrefix(l, "usb 10/100") || strings.Contains(l, "lan"):
				kind = "ethernet"
			}
			ifaces = append(ifaces, Interface{Name: value, Kind: kind})
			port = ""
		}
	}
	return ifaces
}
