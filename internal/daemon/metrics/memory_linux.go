//go:build linux

package metrics

import (
	"context"

	"github.com/shirou/gopsutil/v4/mem"
)

// memoryExtras takes swap and the file cache from the same /proc/meminfo read as the memory used.
// gopsutil's Cached already includes SReclaimable, so Buffers + Cached is free's buff/cache.
func memoryExtras(_ context.Context, v *mem.VirtualMemoryStat) (*SwapUsage, *uint64) {
	swap := &SwapUsage{Total: v.SwapTotal}
	if v.SwapTotal >= v.SwapFree {
		swap.Used = v.SwapTotal - v.SwapFree
	}
	cache := v.Buffers + v.Cached
	return swap, &cache
}
