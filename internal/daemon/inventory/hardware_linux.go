//go:build linux

package inventory

import (
	"context"
	"os"
)

// platformHardware adds what Linux tells through /sys and the firmware's SMBIOS table, and the
// GPUs: NVIDIA through nvidia-smi first, then AMD and Intel DRM cards (the order metrics uses).
func platformHardware(ctx context.Context, inv *Inventory) {
	inv.CPUBaseHz, inv.CPUMaxHz = linuxCPUFreq("/")
	inv.SystemVendor, inv.SystemModel = linuxSystem("/")
	// Readable by root only; the daemon runs as root. Without it, type and speed stay unknown.
	if table, err := os.ReadFile("/sys/firmware/dmi/tables/DMI"); err == nil {
		inv.MemoryType, inv.MemorySpeedMTs = parseSMBIOSMemory(table)
	}
	inv.GPUs = append(append(inv.GPUs, nvidiaGPUs(ctx)...), drmGPUs("/")...)
	inv.Drives = append(inv.Drives, linuxDrives("/")...)
	inv.Interfaces = append(inv.Interfaces, linuxInterfaces("/")...)
}
