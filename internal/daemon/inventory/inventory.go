// Package inventory collects the machine's hardware and OS description: CPU, memory, disks,
// addresses and GPUs. It is written to Connect only when its hash changes (protocol section 8.6).
//
// Dependency: github.com/shirou/gopsutil/v4 (BSD-3-Clause, pure Go, no cgo) for host, CPU,
// memory, disk, network and load data. GPUs come from nvidia-smi on Linux and Windows (NVML
// through the vendor tool, avoiding cgo) and from system_profiler names on macOS.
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
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
)

// GPU describes one accelerator.
type GPU struct {
	Name        string `json:"name"`
	MemoryTotal uint64 `json:"memoryTotalBytes"`
}

// Disk describes one mounted filesystem.
type Disk struct {
	Mount      string `json:"mount"`
	TotalBytes uint64 `json:"totalBytes"`
}

// Inventory is the hardware and OS description. Hash covers everything except UptimeSeconds,
// which changes on every sample and is not inventory.
type Inventory struct {
	Hostname      string   `json:"hostname"`
	OS            string   `json:"os"`
	OSVersion     string   `json:"osVersion"`
	Kernel        string   `json:"kernel"`
	Arch          string   `json:"arch"`
	CPUModel      string   `json:"cpuModel"`
	CPUCores      int      `json:"cpuCores"`
	MemoryTotal   uint64   `json:"memoryTotalBytes"`
	Disks         []Disk   `json:"disks"`
	GPUs          []GPU    `json:"gpus"`
	Addresses     []string `json:"addresses"`
	UptimeSeconds uint64   `json:"uptimeSeconds"`
	Hash          string   `json:"hash"`
}

// Collect samples the inventory. Slow vendor tools are bounded by ctx.
func Collect(ctx context.Context) (Inventory, error) {
	inv := Inventory{Arch: runtime.GOARCH, OS: runtime.GOOS, Disks: []Disk{}, GPUs: []GPU{}, Addresses: []string{}}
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
	}
	if n, err := cpu.CountsWithContext(ctx, true); err == nil {
		inv.CPUCores = n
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
	inv.GPUs = GPUs(ctx)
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

// GPUs lists accelerators. Failures (no driver, no tool) yield an empty list.
func GPUs(ctx context.Context) []GPU {
	switch runtime.GOOS {
	case "linux", "windows":
		return nvidiaGPUs(ctx)
	case "darwin":
		return macGPUs(ctx)
	}
	return nil
}

func nvidiaGPUs(ctx context.Context) []GPU {
	out, err := RunTool(ctx, "nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits")
	if err != nil {
		return nil
	}
	var gpus []GPU
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		name, mem, ok := strings.Cut(line, ",")
		if !ok {
			continue
		}
		mib, _ := strconv.ParseUint(strings.TrimSpace(mem), 10, 64)
		gpus = append(gpus, GPU{Name: strings.TrimSpace(name), MemoryTotal: mib << 20})
	}
	return gpus
}

func macGPUs(ctx context.Context) []GPU {
	out, err := RunTool(ctx, "system_profiler", "SPDisplaysDataType", "-json")
	if err != nil {
		return nil
	}
	var doc struct {
		Displays []struct {
			Model string `json:"sppci_model"`
		} `json:"SPDisplaysDataType"`
	}
	if json.Unmarshal([]byte(out), &doc) != nil {
		return nil
	}
	var gpus []GPU
	for _, d := range doc.Displays {
		if d.Model != "" {
			gpus = append(gpus, GPU{Name: d.Model})
		}
	}
	return gpus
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
