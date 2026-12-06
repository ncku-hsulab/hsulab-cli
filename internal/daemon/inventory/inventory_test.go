package inventory

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Identifiers planted in every fixture. None may reach the inventory.
var secrets = []string{"SER-1234", "4c4c4544-0042", "aa:bb:cc:dd:ee:ff", "ASSET-77", "PART-99", "C02XYZ", "fd626d62"}

func noSecrets(t *testing.T, v any) {
	t.Helper()
	data, _ := json.Marshal(v)
	for _, s := range secrets {
		if strings.Contains(string(data), s) {
			t.Fatalf("identifier %q leaked: %s", s, data)
		}
	}
}

func write(t *testing.T, root, path, content string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, root, path, target string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, full); err != nil {
		t.Fatal(err)
	}
}

// A Linux /sys tree: a workstation with an NVMe and a SATA disk, an AMD and an Intel GPU, wired
// and wireless NICs, bridges, and serials everywhere the kernel puts them.
func linuxTree(t *testing.T) string {
	root := t.TempDir()
	write(t, root, "sys/devices/system/cpu/cpu0/cpufreq/base_frequency", "2100000\n")
	write(t, root, "sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "4100000\n")
	write(t, root, "sys/class/dmi/id/sys_vendor", "To Be Filled By O.E.M.\n")
	write(t, root, "sys/class/dmi/id/product_name", "System Product Name\n")
	write(t, root, "sys/class/dmi/id/board_vendor", "ASUSTeK COMPUTER INC.\n")
	write(t, root, "sys/class/dmi/id/board_name", "PRO WS W790E-SAGE SE\n")
	write(t, root, "sys/class/dmi/id/product_serial", "SER-1234\n")
	write(t, root, "sys/class/dmi/id/product_uuid", "4c4c4544-0042\n")

	write(t, root, "sys/block/nvme0n1/size", "3907029168\n")
	write(t, root, "sys/block/nvme0n1/device/model", "Samsung SSD 990 PRO 2TB                 \n")
	write(t, root, "sys/block/nvme0n1/device/serial", "SER-1234\n")
	write(t, root, "sys/block/sda/size", "7814037168\n")
	write(t, root, "sys/block/sda/device/model", "WDC WD40EFRX-68N\n")
	write(t, root, "sys/block/sda/queue/rotational", "1\n")
	write(t, root, "sys/block/vda/size", "2097152\n")
	write(t, root, "sys/block/vda/queue/rotational", "1\n")
	write(t, root, "sys/block/loop0/size", "1000\n")
	write(t, root, "sys/block/sr0/size", "8192\n")
	write(t, root, "sys/block/dm-0/size", "1000\n")

	write(t, root, "sys/class/net/eno1/device/vendor", "0x8086\n")
	write(t, root, "sys/class/net/eno1/type", "1\n")
	write(t, root, "sys/class/net/eno1/speed", "10000\n")
	write(t, root, "sys/class/net/eno1/address", "aa:bb:cc:dd:ee:ff\n")
	write(t, root, "sys/class/net/wlp3s0/device/vendor", "0x8086\n")
	write(t, root, "sys/class/net/wlp3s0/type", "1\n")
	write(t, root, "sys/class/net/wlp3s0/wireless/x", "")
	write(t, root, "sys/class/net/wlp3s0/speed", "-1\n")
	write(t, root, "sys/class/net/docker0/type", "1\n")
	write(t, root, "sys/class/net/lo/type", "772\n")

	write(t, root, "sys/class/drm/card1/device/vendor", "0x8086\n")
	write(t, root, "sys/class/drm/card0/device/vendor", "0x1002\n")
	write(t, root, "sys/class/drm/card0/device/product_name", "AMD Radeon PRO W7900\n")
	write(t, root, "sys/class/drm/card0/device/mem_info_vram_total", "51522830336\n")
	write(t, root, "sys/class/drm/card0/device/serial_number", "SER-1234\n")
	write(t, root, "sys/class/drm/card2/device/vendor", "0x10de\n") // NVIDIA: nvidia-smi's
	write(t, root, "sys/class/drm/card0-DP-1/status", "connected\n")
	write(t, root, "sys/module/amdgpu/version", "6.8.5\n")
	link(t, root, "sys/class/drm/card0/device/driver", "../../../bus/pci/drivers/amdgpu")
	link(t, root, "sys/class/drm/card1/device/driver", "../../../bus/pci/drivers/i915")
	return root
}

func TestLinuxSysfs(t *testing.T) {
	root := linuxTree(t)
	base, maxHz := linuxCPUFreq(root)
	if base != 2_100_000_000 || maxHz != 4_100_000_000 {
		t.Fatalf("frequencies %d %d", base, maxHz)
	}
	vendor, model := linuxSystem(root)
	if vendor != "ASUSTeK COMPUTER INC." || model != "PRO WS W790E-SAGE SE" {
		t.Fatalf("placeholder system names fall back to the board: %q %q", vendor, model)
	}
	drives := linuxDrives(root)
	want := []Drive{
		{Model: "Samsung SSD 990 PRO 2TB", SizeBytes: 3907029168 * 512, Kind: "nvme"},
		{Model: "WDC WD40EFRX-68N", SizeBytes: 7814037168 * 512, Kind: "hdd"},
		{SizeBytes: 2097152 * 512},
	}
	if !reflect.DeepEqual(drives, want) {
		t.Fatalf("drives %+v", drives)
	}
	ifaces := linuxInterfaces(root)
	if !reflect.DeepEqual(ifaces, []Interface{{Name: "eno1", Kind: "ethernet", SpeedMbps: 10000}, {Name: "wlp3s0", Kind: "wifi"}}) {
		t.Fatalf("interfaces %+v", ifaces)
	}
	if !PhysicalNIC(root, "eno1") || PhysicalNIC(root, "docker0") {
		t.Fatal("only device-backed interfaces are physical")
	}
	gpus := drmGPUs(root)
	wantGPUs := []GPU{
		{Name: "AMD Radeon PRO W7900", Vendor: "AMD", DriverVersion: "amdgpu 6.8.5", MemoryTotal: 51522830336},
		{Vendor: "Intel", DriverVersion: "i915"},
	}
	if !reflect.DeepEqual(gpus, wantGPUs) {
		t.Fatalf("AMD before Intel, NVIDIA and connectors skipped: %+v", gpus)
	}
	noSecrets(t, []any{vendor, model, drives, ifaces, gpus})
}

func TestLinuxSystemKeepsRealNames(t *testing.T) {
	root := t.TempDir()
	write(t, root, "sys/class/dmi/id/sys_vendor", "QEMU\n")
	write(t, root, "sys/class/dmi/id/product_name", "Standard PC (Q35 + ICH9, 2009)\n")
	if v, m := linuxSystem(root); v != "QEMU" || m != "Standard PC (Q35 + ICH9, 2009)" {
		t.Fatalf("a VM says what it is: %q %q", v, m)
	}
	if v, m := linuxSystem(t.TempDir()); v != "" || m != "" {
		t.Fatal("nothing readable stays empty")
	}
}

// smbios builds one structure: formatted area (type, length, handle, fields) and its strings.
func smbios(typ byte, fields []byte, strs ...string) []byte {
	b := append([]byte{typ, byte(4 + len(fields)), 0, 0}, fields...)
	for _, s := range strs {
		b = append(append(b, s...), 0)
	}
	if len(strs) == 0 {
		b = append(b, 0)
	}
	return append(b, 0)
}

// memoryDevice is a type 17 formatted area (after the 4-byte header) up to configured speed.
func memoryDevice(sizeMB uint16, memType byte, speed, configured uint16) []byte {
	f := make([]byte, 0x28-4)
	binary.LittleEndian.PutUint16(f[0x0C-4:], sizeMB)
	f[0x12-4] = memType
	binary.LittleEndian.PutUint16(f[0x15-4:], speed)
	f[0x17-4], f[0x18-4], f[0x19-4], f[0x1A-4] = 1, 2, 3, 4 // manufacturer, serial, asset, part strings
	binary.LittleEndian.PutUint16(f[0x20-4:], configured)
	return f
}

func TestSMBIOSMemory(t *testing.T) {
	var table []byte
	table = append(table, smbios(1, make([]byte, 0x1B-4), "Supermicro", "SYS-421GE", "1.0", "SER-1234")...)
	for range 4 {
		table = append(table, smbios(17, memoryDevice(32768, 0x22, 5600, 4800), "Samsung", "SER-1234", "ASSET-77", "PART-99")...)
	}
	table = append(table, smbios(17, memoryDevice(0, 0x22, 0, 0), "NO DIMM")...) // empty slot
	table = append(table, smbios(17, memoryDevice(16384, 0x1A, 3200, 0), "Hynix")...)
	table = append(table, smbios(127, nil)...)
	typ, speed := parseSMBIOSMemory(table)
	if typ != "DDR5" || speed != 4800 {
		t.Fatalf("the most common type at its configured speed: %q %d", typ, speed)
	}
	noSecrets(t, []any{typ, speed})

	// QEMU describes its memory as type 0x07 "RAM" with no speed: both stay unknown.
	qemu := append(smbios(17, memoryDevice(65535, 0x07, 0, 0), "DIMM 0", "QEMU"), smbios(127, nil)...)
	if typ, speed := parseSMBIOSMemory(qemu); typ != "" || speed != 0 {
		t.Fatalf("QEMU memory is unknown, not %q %d", typ, speed)
	}
	if typ, _ := parseSMBIOSMemory([]byte{17, 200, 0}); typ != "" {
		t.Fatal("a truncated table reads nothing")
	}
}

const systemProfiler = `{
  "SPHardwareDataType": [{"_name": "hardware_overview", "chip_type": "Apple M5", "machine_model": "Mac17,2",
    "machine_name": "MacBook Pro", "physical_memory": "32 GB", "serial_number": "C02XYZ",
    "platform_UUID": "4c4c4544-0042", "provisioning_UDID": "4c4c4544-0042"}],
  "SPMemoryDataType": [{"dimm_manufacturer": "Micron", "dimm_type": "LPDDR5", "SPMemoryDataType": "32 GB"}],
  "SPDisplaysDataType": [{"_name": "Apple M5", "spdisplays_vendor": "sppci_vendor_Apple", "sppci_cores": "10",
    "sppci_device_type": "spdisplays_gpu", "sppci_model": "Apple M5",
    "spdisplays_ndrvs": [{"_name": "Color LCD", "_spdisplays_display-serial-number": "fd626d62"}]}],
  "SPNVMeDataType": [{"_items": [{"_name": "APPLE SSD AP1024Z", "device_model": "APPLE SSD AP1024Z",
    "device_serial": "SER-1234", "size_in_bytes": 1000555581440}], "_name": "Apple SSD Controller"}],
  "SPSerialATADataType": []
}`

const intelMacProfiler = `{
  "SPMemoryDataType": [{"_items": [{"dimm_type": "DDR4", "dimm_speed": "2667 MHz", "dimm_serial_number": "SER-1234"},
    {"dimm_type": "DDR4", "dimm_speed": "2667 MHz"}]}],
  "SPDisplaysDataType": [{"sppci_model": "Intel UHD Graphics 630", "spdisplays_vendor": "Intel", "spdisplays_vram": "1536 MB"},
    {"sppci_model": "AMD Radeon Pro 5500M", "spdisplays_vendor": "sppci_vendor_amd", "spdisplays_vram": "8 GB"}],
  "SPSerialATADataType": [{"_items": [{"_name": "Hard Disk", "device_model": "ST1000", "size_in_bytes": 1000204886016,
    "spsata_medium_type": "Rotational", "device_serial": "SER-1234"}]}]
}`

func TestSystemProfiler(t *testing.T) {
	f := parseSystemProfiler([]byte(systemProfiler))
	want := macFacts{
		SystemModel: "MacBook Pro", MemoryType: "LPDDR5",
		GPUs:   []GPU{{Name: "Apple M5", Vendor: "Apple"}},
		Drives: []Drive{{Model: "APPLE SSD AP1024Z", SizeBytes: 1000555581440, Kind: "nvme"}},
	}
	if !reflect.DeepEqual(f, want) {
		t.Fatalf("Apple silicon %+v", f)
	}
	noSecrets(t, f)

	f = parseSystemProfiler([]byte(intelMacProfiler))
	if f.MemoryType != "DDR4" || f.MemorySpeed != 2667 || len(f.GPUs) != 2 ||
		f.GPUs[0] != (GPU{Name: "Intel UHD Graphics 630", Vendor: "Intel", MemoryTotal: 1536 << 20}) ||
		f.GPUs[1] != (GPU{Name: "AMD Radeon Pro 5500M", Vendor: "AMD", MemoryTotal: 8 << 30}) ||
		!reflect.DeepEqual(f.Drives, []Drive{{Model: "ST1000", SizeBytes: 1000204886016, Kind: "hdd"}}) {
		t.Fatalf("Intel Mac %+v", f)
	}
	noSecrets(t, f)
	if !reflect.DeepEqual(parseSystemProfiler([]byte("not json")), macFacts{}) {
		t.Fatal("bad output reads nothing")
	}
}

const hardwarePorts = `
Hardware Port: Ethernet Adapter (en4)
Device: en4
Ethernet Address: aa:bb:cc:dd:ee:ff

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: aa:bb:cc:dd:ee:ff

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: aa:bb:cc:dd:ee:ff

Hardware Port: Thunderbolt Ethernet Slot 1
Device: en7
Ethernet Address: aa:bb:cc:dd:ee:ff

VLAN Configurations
===================
`

func TestHardwarePorts(t *testing.T) {
	all := parseHardwarePorts(hardwarePorts, nil)
	want := []Interface{{Name: "en4", Kind: "ethernet"}, {Name: "bridge0", Kind: "other"}, {Name: "en0", Kind: "wifi"}, {Name: "en7", Kind: "ethernet"}}
	if !reflect.DeepEqual(all, want) {
		t.Fatalf("ports %+v", all)
	}
	noSecrets(t, all)
	up := parseHardwarePorts(hardwarePorts, func(d string) bool { return d == "en0" })
	if !reflect.DeepEqual(up, []Interface{{Name: "en0", Kind: "wifi"}}) {
		t.Fatalf("only the ports that are up: %+v", up)
	}
}

func TestNvidiaGPUs(t *testing.T) {
	out := "NVIDIA H100L-3-47C, 46080, 595.71.05\nNVIDIA GeForce RTX 4090, [N/A], [N/A]\n, 1, 2\n"
	got := parseNvidiaGPUs(out)
	want := []GPU{
		{Name: "NVIDIA H100L-3-47C", Vendor: "NVIDIA", DriverVersion: "595.71.05", MemoryTotal: 46080 << 20},
		{Name: "NVIDIA GeForce RTX 4090", Vendor: "NVIDIA"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("gpus %+v", got)
	}
}

func TestCPUVendorAndClean(t *testing.T) {
	for _, c := range []struct{ id, model, want string }{
		{"GenuineIntel", "INTEL(R) XEON(R) GOLD 6548Y+", "Intel"},
		{"AuthenticAMD", "AMD EPYC 9654", "AMD"},
		{"0x41", "", "ARM"},
		{"", "Apple M5", "Apple"},
		{"", "Some CPU", ""},
	} {
		if got := cpuVendor(c.id, c.model); got != c.want {
			t.Errorf("cpuVendor(%q, %q) = %q", c.id, c.model, got)
		}
	}
	for _, junk := range []string{"To Be Filled By O.E.M.", " Default string ", "Not Specified\x00", "0123456789"} {
		if clean(junk) != "" {
			t.Errorf("clean(%q) kept a placeholder", junk)
		}
	}
}

// The cache collects once, again only after MaxAge, keeps the last value through a failure, and
// GPUCount never collects.
func TestCache(t *testing.T) {
	calls := 0
	fail := false
	c := NewCache(func(context.Context) (Inventory, error) {
		calls++
		if fail {
			return Inventory{}, errors.New("tool timed out")
		}
		return Inventory{Hash: string(rune('a' + calls)), GPUs: make([]GPU, calls)}, nil
	})
	clock := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return clock }
	if c.GPUCount() != -1 || calls != 0 {
		t.Fatal("GPUCount before the first collection is -1 and collects nothing")
	}
	first, _ := c.Get(context.Background())
	again, _ := c.Get(context.Background())
	if calls != 1 || first.Hash != again.Hash || c.GPUCount() != 1 {
		t.Fatalf("cached: %d calls", calls)
	}
	clock = clock.Add(MaxAge)
	if inv, _ := c.Get(context.Background()); calls != 2 || inv.Hash == first.Hash {
		t.Fatal("re-collected after MaxAge")
	}
	clock = clock.Add(MaxAge)
	fail = true
	if inv, err := c.Get(context.Background()); err != nil || len(inv.GPUs) != 2 {
		t.Fatalf("a failed collection keeps the last value: %v %v", inv, err)
	}
}
