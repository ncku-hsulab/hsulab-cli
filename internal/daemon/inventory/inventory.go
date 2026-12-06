// Package inventory collects the machine's hardware and OS description: CPU, memory, system model,
// GPUs, drives, network interfaces, mounts and addresses. It is written to Connect only when its
// hash changes (protocol section 8.6).
//
// Hardware facts only: never serial numbers, UUIDs, MAC addresses, asset tags or part numbers. A
// value the platform does not give is left empty or zero, never filled with a placeholder.
//
// Collecting runs vendor tools (nvidia-smi, system_profiler) and reads firmware tables, so it is
// not cheap: the daemon collects once at start and keeps the result in a Cache, which re-collects
// at most hourly. Live usage is the metrics package's job, never this one's.
//
// Dependency: github.com/shirou/gopsutil/v4 (BSD-3-Clause, pure Go, no cgo) for host, CPU, memory
// and disk data. The rest comes from /proc and /sys on Linux, sysctl, system_profiler and
// networksetup on macOS, and nvidia-smi where it is installed.
package inventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
)

// GPU describes one accelerator. The order is the one metrics reports usage in.
type GPU struct {
	Name          string `json:"name"`
	Vendor        string `json:"vendor,omitempty"`
	DriverVersion string `json:"driverVersion,omitempty"`
	MemoryTotal   uint64 `json:"memoryTotalBytes"`
}

// Disk describes one mounted filesystem.
type Disk struct {
	Mount      string `json:"mount"`
	TotalBytes uint64 `json:"totalBytes"`
}

// Drive describes one physical (or virtual) disk device, not a mount.
type Drive struct {
	Model     string `json:"model,omitempty"`
	SizeBytes uint64 `json:"sizeBytes"`
	// Kind is "nvme", "ssd" or "hdd"; empty when the platform does not say.
	Kind string `json:"kind,omitempty"`
}

// Interface describes one network interface, without its MAC address.
type Interface struct {
	Name string `json:"name"`
	// Kind is "ethernet", "wifi" or "other".
	Kind      string `json:"kind"`
	SpeedMbps uint32 `json:"speedMbps,omitempty"`
}

// Inventory is the hardware and OS description. Hash covers everything except UptimeSeconds,
// which changes on every sample and is not inventory.
type Inventory struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	OSVersion string `json:"osVersion"`
	Kernel    string `json:"kernel"`
	Arch      string `json:"arch"`

	CPUVendor        string `json:"cpuVendor,omitempty"`
	CPUModel         string `json:"cpuModel"`
	CPUCores         int    `json:"cpuCores"` // logical processors (threads)
	CPUPhysicalCores int    `json:"cpuPhysicalCores,omitempty"`
	CPUBaseHz        uint64 `json:"cpuBaseHz,omitempty"`
	CPUMaxHz         uint64 `json:"cpuMaxHz,omitempty"`

	MemoryTotal    uint64 `json:"memoryTotalBytes"`
	MemoryType     string `json:"memoryType,omitempty"`
	MemorySpeedMTs uint32 `json:"memorySpeedMTs,omitempty"`

	SystemVendor string `json:"systemVendor,omitempty"`
	SystemModel  string `json:"systemModel,omitempty"`

	Disks         []Disk      `json:"disks"`
	Drives        []Drive     `json:"drives"`
	GPUs          []GPU       `json:"gpus"`
	Interfaces    []Interface `json:"interfaces"`
	Addresses     []string    `json:"addresses"`
	UptimeSeconds uint64      `json:"uptimeSeconds"`
	Hash          string      `json:"hash"`
}

// Collect samples the inventory. Slow vendor tools are bounded by ctx and a per-tool deadline.
func Collect(ctx context.Context) (Inventory, error) {
	inv := Inventory{
		Arch: runtime.GOARCH, OS: runtime.GOOS,
		Disks: []Disk{}, Drives: []Drive{}, GPUs: []GPU{}, Interfaces: []Interface{}, Addresses: []string{},
	}
	if h, err := host.InfoWithContext(ctx); err == nil {
		inv.Hostname = h.Hostname
		inv.OSVersion = h.PlatformVersion
		if h.Platform != "" {
			inv.OS = h.Platform
		}
		inv.Kernel = h.KernelVersion
		inv.UptimeSeconds = h.Uptime
	}
	if infos, err := cpu.InfoWithContext(ctx); err == nil && len(infos) > 0 {
		inv.CPUModel = strings.TrimSpace(infos[0].ModelName)
		inv.CPUVendor = cpuVendor(infos[0].VendorID, inv.CPUModel)
	}
	if n, err := cpu.CountsWithContext(ctx, true); err == nil {
		inv.CPUCores = n
	}
	if n, err := cpu.CountsWithContext(ctx, false); err == nil && n > 0 {
		inv.CPUPhysicalCores = n
	}
	if v, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		inv.MemoryTotal = v.Total
	}
	if parts, err := disk.PartitionsWithContext(ctx, false); err == nil {
		for _, p := range parts {
			usage, err := disk.UsageWithContext(ctx, p.Mountpoint)
			if err != nil {
				continue
			}
			inv.Disks = append(inv.Disks, Disk{Mount: p.Mountpoint, TotalBytes: usage.Total})
		}
	}
	inv.Addresses = Addresses()
	platformHardware(ctx, &inv)
	inv.Hash = hashOf(inv)
	return inv, nil
}

// hashOf hashes the canonical JSON of the inventory without uptime and hash itself.
func hashOf(inv Inventory) string {
	c := inv
	c.UptimeSeconds = 0
	c.Hash = ""
	data, _ := json.Marshal(c)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// MaxAge is how long a collected inventory is reused: hardware rarely changes, and collecting runs
// vendor tools.
const MaxAge = time.Hour

// Cache keeps the last inventory and re-collects it only when it is older than MaxAge. Safe for
// concurrent use; a caller arriving during a collection waits for it instead of starting another.
type Cache struct {
	collect func(context.Context) (Inventory, error)
	now     func() time.Time

	mu  sync.Mutex
	inv Inventory
	at  time.Time
	ok  bool
}

// NewCache wraps collect (Collect when nil).
func NewCache(collect func(context.Context) (Inventory, error)) *Cache {
	if collect == nil {
		collect = Collect
	}
	return &Cache{collect: collect, now: time.Now}
}

// Get returns the cached inventory, collecting it first when there is none or it is older than
// MaxAge. A failed collection keeps the previous value.
func (c *Cache) Get(ctx context.Context) (Inventory, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ok && c.now().Sub(c.at) < MaxAge {
		return c.inv, nil
	}
	inv, err := c.collect(ctx)
	if err != nil {
		if c.ok {
			return c.inv, nil
		}
		return Inventory{}, err
	}
	c.inv, c.at, c.ok = inv, c.now(), true
	return inv, nil
}

// GPUCount is the number of GPUs in the cached inventory, or -1 before the first collection. It
// never collects: the metrics sampler calls it on every sample.
func (c *Cache) GPUCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ok {
		return -1
	}
	return len(c.inv.GPUs)
}

// Addresses lists non-loopback unicast addresses, without link-local IPv6.
func Addresses() []string {
	out := []string{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, ipnet.IP.String())
		}
	}
	return out
}

// cpuVendor names the CPU maker from the CPUID vendor or ARM implementer, or from the model name.
func cpuVendor(vendorID, model string) string {
	switch strings.ToLower(strings.TrimSpace(vendorID)) {
	case "genuineintel":
		return "Intel"
	case "authenticamd":
		return "AMD"
	case "0x41", "arm":
		return "ARM"
	case "0x61", "apple":
		return "Apple"
	case "0xc0":
		return "Ampere"
	}
	m := strings.ToLower(model)
	switch {
	case strings.HasPrefix(m, "apple "):
		return "Apple"
	case strings.Contains(m, "intel"):
		return "Intel"
	case strings.HasPrefix(m, "amd "):
		return "AMD"
	}
	return ""
}

// junkStrings are the placeholders firmware writes when a maker filled nothing in.
var junkStrings = []string{
	"to be filled by o.e.m.", "to be filled by oem", "system product name", "system manufacturer",
	"default string", "not specified", "not applicable", "none", "n/a", "na", "unknown", "o.e.m.",
	"oem", "invalid", "type1productname", "type2 - board product name", "base board product name",
	"0123456789", "x.x",
}

// clean trims a firmware or tool string and drops placeholders.
func clean(s string) string {
	s = strings.TrimSpace(strings.Trim(s, "\x00"))
	l := strings.ToLower(s)
	for _, junk := range junkStrings {
		if l == junk {
			return ""
		}
	}
	return s
}

// RunTool runs a fixed system tool with a deadline.
func RunTool(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var stdout bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // fixed tools with fixed arguments
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return stdout.String(), nil
}
