//go:build !linux && !darwin

package metrics

import (
	"context"

	"github.com/shirou/gopsutil/v4/mem"
)

// memoryExtras reads swap where gopsutil can (the Windows page file); the file cache is unknown.
func memoryExtras(ctx context.Context, _ *mem.VirtualMemoryStat) (*SwapUsage, *uint64) {
	if s, err := mem.SwapMemoryWithContext(ctx); err == nil {
		return &SwapUsage{Used: s.Used, Total: s.Total}, nil
	}
	return nil, nil
}
