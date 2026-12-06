package inventory

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Linux readers. Each takes the filesystem root, so tests run them on a fixture tree on any OS.
// Only files that hold hardware facts are read: never product_serial, product_uuid, board_serial,
// chassis_serial or a NIC's address.

func readTrim(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func readUint(path string) uint64 {
	n, err := strconv.ParseUint(readTrim(path), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// linuxCPUFreq reads cpu0's base and maximum frequency (kHz in sysfs). Virtual machines and some
// drivers have neither; they stay zero.
func linuxCPUFreq(root string) (base, maxHz uint64) {
	dir := filepath.Join(root, "sys/devices/system/cpu/cpu0/cpufreq")
	return readUint(filepath.Join(dir, "base_frequency")) * 1000, readUint(filepath.Join(dir, "cpuinfo_max_freq")) * 1000
}

// genericModels are DMI product names that say nothing about the machine; the board names it then.
var genericModels = []string{"standard pc", "virtual machine", "kvm", "bochs"}

// linuxSystem reads the system maker and model from DMI, falling back to the board's when the
// system's are missing, placeholders or generic (a virtual machine's board, if it has one).
func linuxSystem(root string) (vendor, model string) {
	dir := filepath.Join(root, "sys/class/dmi/id")
	vendor, model = clean(readTrim(filepath.Join(dir, "sys_vendor"))), clean(readTrim(filepath.Join(dir, "product_name")))
	generic := slices.ContainsFunc(genericModels, func(g string) bool { return strings.HasPrefix(strings.ToLower(model), g) })
	if vendor != "" && model != "" && !generic {
		return vendor, model
	}
	boardVendor, boardModel := clean(readTrim(filepath.Join(dir, "board_vendor"))), clean(readTrim(filepath.Join(dir, "board_name")))
	if boardModel != "" {
		return boardVendor, boardModel
	}
	return vendor, model
}

// skippedBlock are block devices that are not drives: loop files, RAM disks, device-mapper and
// software RAID volumes, optical drives, network block devices, floppies.
var skippedBlock = []string{"loop", "ram", "zram", "dm-", "sr", "md", "nbd", "fd"}

// linuxDrives lists /sys/block: model, size (512-byte sectors) and kind. Paravirtual disks (vd*,
// xvd*) report no meaningful kind, so theirs stays empty.
func linuxDrives(root string) []Drive {
	dir := filepath.Join(root, "sys/block")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var drives []Drive
	for _, e := range entries {
		name := e.Name()
		if slices.ContainsFunc(skippedBlock, func(p string) bool { return strings.HasPrefix(name, p) }) {
			continue
		}
		base := filepath.Join(dir, name)
		size := readUint(filepath.Join(base, "size")) * 512
		if size == 0 {
			continue
		}
		d := Drive{Model: clean(readTrim(filepath.Join(base, "device/model"))), SizeBytes: size}
		switch {
		case strings.HasPrefix(name, "nvme"):
			d.Kind = "nvme"
		case strings.HasPrefix(name, "vd"), strings.HasPrefix(name, "xvd"):
		case readTrim(filepath.Join(base, "queue/rotational")) == "1":
			d.Kind = "hdd"
		case readTrim(filepath.Join(base, "queue/rotational")) == "0":
			d.Kind = "ssd"
		}
		drives = append(drives, d)
	}
	return drives
}

// linuxInterfaces lists network interfaces backed by a device (physical or virtio): bridges,
// veths, tunnels and loopback have none and are left out.
func linuxInterfaces(root string) []Interface {
	dir := filepath.Join(root, "sys/class/net")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Interface
	for _, e := range entries {
		base := filepath.Join(dir, e.Name())
		if _, err := os.Stat(filepath.Join(base, "device")); err != nil {
			continue
		}
		ifc := Interface{Name: e.Name(), Kind: "other"}
		if _, err := os.Stat(filepath.Join(base, "wireless")); err == nil {
			ifc.Kind = "wifi"
		} else if readTrim(filepath.Join(base, "type")) == "1" {
			ifc.Kind = "ethernet"
		}
		// speed is -1 or unreadable while the link is down.
		if mbps, err := strconv.Atoi(readTrim(filepath.Join(base, "speed"))); err == nil && mbps > 0 {
			ifc.SpeedMbps = uint32(mbps) //nolint:gosec // link speeds fit
		}
		out = append(out, ifc)
	}
	return out
}

// PhysicalNIC reports whether a Linux interface is backed by a device, the same rule as the
// inventory's interface list. Metrics counts traffic on these only, so a container's packets are
// not counted again on its bridge and veth.
func PhysicalNIC(root, name string) bool {
	_, err := os.Stat(filepath.Join(root, "sys/class/net", name, "device"))
	return err == nil
}

// gpuVendors are the PCI vendor IDs whose cards the DRM readers cover. NVIDIA (0x10de) comes from
// nvidia-smi instead; virtual display adapters are not GPUs.
var gpuVendors = map[string]string{"0x1002": "AMD", "0x8086": "Intel"}

// DRMCards lists the device directories of AMD and Intel GPUs: AMD first, then Intel, each in card
// order. The inventory and the live metrics read them in the same order. Intel's DRM driver
// reports no live usage, so its cards come last and the usage list stays a prefix of the GPUs.
func DRMCards(root string) []string {
	dir := filepath.Join(root, "sys/class/drm")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	type card struct {
		intel bool
		n     int
		path  string
	}
	var cards []card
	for _, e := range entries {
		num, ok := strings.CutPrefix(e.Name(), "card")
		n, err := strconv.Atoi(num)
		if !ok || err != nil {
			continue // card0-HDMI-A-1, renderD128, version
		}
		dev := filepath.Join(dir, e.Name(), "device")
		vendor := gpuVendors[readTrim(filepath.Join(dev, "vendor"))]
		if vendor != "" {
			cards = append(cards, card{vendor == "Intel", n, dev})
		}
	}
	sort.Slice(cards, func(i, j int) bool {
		if cards[i].intel != cards[j].intel {
			return !cards[i].intel
		}
		return cards[i].n < cards[j].n
	})
	out := make([]string, 0, len(cards))
	for _, c := range cards {
		out = append(out, c.path)
	}
	return out
}

// drmGPUs describes the DRM cards: vendor, VRAM where the driver reports it, the driver and its
// version. A name only when the driver gives one (amdgpu's product_name); no PCI-ID guesses.
func drmGPUs(root string) []GPU {
	var gpus []GPU
	for _, dev := range DRMCards(root) {
		g := GPU{
			Vendor:      gpuVendors[readTrim(filepath.Join(dev, "vendor"))],
			Name:        clean(readTrim(filepath.Join(dev, "product_name"))),
			MemoryTotal: readUint(filepath.Join(dev, "mem_info_vram_total")),
		}
		if link, err := os.Readlink(filepath.Join(dev, "driver")); err == nil {
			driver := filepath.Base(link)
			g.DriverVersion = driver
			if v := readTrim(filepath.Join(root, "sys/module", driver, "version")); v != "" {
				g.DriverVersion = driver + " " + v
			}
		}
		gpus = append(gpus, g)
	}
	return gpus
}

// byteAt, word and dword read a structure's little-endian field, or zero past its end (an older
// SMBIOS version's shorter structure).
func byteAt(f []byte, off int) byte {
	if off >= len(f) {
		return 0
	}
	return f[off]
}

func word(f []byte, off int) uint16 {
	if off+2 > len(f) {
		return 0
	}
	return binary.LittleEndian.Uint16(f[off : off+2])
}

func dword(f []byte, off int) uint32 {
	if off+4 > len(f) {
		return 0
	}
	return binary.LittleEndian.Uint32(f[off : off+4])
}

// smbiosMemoryTypes are the SMBIOS 3.x type 17 memory types worth naming. Other, Unknown and the
// generic "RAM" (what QEMU reports) are left out.
var smbiosMemoryTypes = map[byte]string{
	0x12: "DDR", 0x13: "DDR2", 0x18: "DDR3", 0x1A: "DDR4", 0x1B: "LPDDR", 0x1C: "LPDDR2",
	0x1D: "LPDDR3", 0x1E: "LPDDR4", 0x20: "HBM", 0x21: "HBM2", 0x22: "DDR5", 0x23: "LPDDR5", 0x24: "HBM3",
}

// parseSMBIOSMemory reads the memory devices (type 17) of a raw SMBIOS table
// (/sys/firmware/dmi/tables/DMI): the type most installed modules have and the highest speed among
// them (the configured speed when given, else the rated one). Only the formatted fields are read;
// the strings (locator, maker, serial, asset tag, part number) are skipped, never decoded.
func parseSMBIOSMemory(table []byte) (memType string, speedMTs uint32) {
	counts := map[string]int{}
	speeds := map[string]uint32{}
	for i := 0; i+4 <= len(table); {
		typ, length := table[i], int(table[i+1])
		if length < 4 || i+length > len(table) {
			break
		}
		f := table[i : i+length]
		if typ == 17 && length >= 0x17 {
			name, known := smbiosMemoryTypes[byteAt(f, 0x12)]
			if word(f, 0x0C) != 0 && known {
				counts[name]++
				speed := uint32(word(f, 0x15))
				if configured := uint32(word(f, 0x20)); configured != 0 && configured != 0xFFFF {
					speed = configured
				}
				if speed == 0xFFFF {
					speed = dword(f, 0x54) // extended speed, SMBIOS 3.3
				}
				speeds[name] = max(speeds[name], speed)
			}
		}
		if typ == 127 { // end of table
			break
		}
		// Skip the string set: it ends with two NULs.
		j := i + length
		for j+1 < len(table) && (table[j] != 0 || table[j+1] != 0) {
			j++
		}
		i = j + 2
	}
	best := 0
	for name, n := range counts {
		if n > best || (n == best && name < memType) {
			memType, best = name, n
		}
	}
	return memType, speeds[memType]
}
