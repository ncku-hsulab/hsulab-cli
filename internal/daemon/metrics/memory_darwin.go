//go:build darwin

package metrics

import (
	"context"
	"encoding/binary"

	"github.com/shirou/gopsutil/v4/mem"
	"golang.org/x/sys/unix"
)

// memoryExtras reads swap (sysctl vm.swapusage) and the file-backed pages (vm_stat's
// "File-backed pages", sysctl vm.vm_page_external_count): sysctls, nothing spawned.
func memoryExtras(ctx context.Context, _ *mem.VirtualMemoryStat) (*SwapUsage, *uint64) {
	var swap *SwapUsage
	if s, err := mem.SwapMemoryWithContext(ctx); err == nil {
		swap = &SwapUsage{Used: s.Used, Total: s.Total}
	}
	var cache *uint64
	pages, ok1 := sysctlNumber("vm.vm_page_external_count")
	size, ok2 := sysctlNumber("vm.pagesize")
	if ok1 && ok2 {
		bytes := pages * size
		cache = &bytes
	}
	return swap, cache
}

// sysctlNumber reads an integer sysctl of either width (the kernel's types differ by release).
func sysctlNumber(name string) (uint64, bool) {
	raw, err := unix.SysctlRaw(name)
	if err != nil {
		return 0, false
	}
	switch len(raw) {
	case 4:
		return uint64(binary.LittleEndian.Uint32(raw)), true
	case 8:
		return binary.LittleEndian.Uint64(raw), true
	}
	return 0, false
}
