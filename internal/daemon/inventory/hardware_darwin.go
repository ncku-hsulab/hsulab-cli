//go:build darwin

package inventory

import (
	"context"
	"net"

	"golang.org/x/sys/unix"
)

// platformHardware adds what macOS tells through sysctl (no process), one system_profiler run and
// networksetup. Apple silicon reports no CPU frequency; it stays unknown.
func platformHardware(ctx context.Context, inv *Inventory) {
	inv.SystemVendor = "Apple"
	if brand, err := unix.Sysctl("machdep.cpu.brand_string"); err == nil && clean(brand) != "" {
		inv.CPUModel = clean(brand)
		inv.CPUVendor = cpuVendor("", inv.CPUModel)
	}
	if hz, err := unix.SysctlUint64("hw.cpufrequency"); err == nil {
		inv.CPUBaseHz = hz
	}
	if hz, err := unix.SysctlUint64("hw.cpufrequency_max"); err == nil {
		inv.CPUMaxHz = hz
	}
	if out, err := RunTool(ctx, "system_profiler", SystemProfilerTypes...); err == nil {
		f := parseSystemProfiler([]byte(out))
		inv.SystemModel = f.SystemModel
		inv.MemoryType, inv.MemorySpeedMTs = f.MemoryType, f.MemorySpeed
		inv.GPUs = append(inv.GPUs, f.GPUs...)
		inv.Drives = append(inv.Drives, f.Drives...)
	}
	if out, err := RunTool(ctx, "networksetup", "-listallhardwareports"); err == nil {
		inv.Interfaces = append(inv.Interfaces, parseHardwarePorts(out, connected)...)
	}
}

// connected reports whether an interface is up with an address beyond link-local. macOS lists
// every Thunderbolt and adapter port as up and running, connected or not; an address tells.
func connected(name string) bool {
	ifc, err := net.InterfaceByName(name)
	if err != nil || ifc.Flags&net.FlagUp == 0 {
		return false
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLinkLocalUnicast() && !ipnet.IP.IsLoopback() {
			return true
		}
	}
	return false
}
