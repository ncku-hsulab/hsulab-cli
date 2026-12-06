//go:build darwin

package metrics

import (
	"context"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"
)

// macGPUs reads the accelerator's PerformanceStatistics through ioreg (no powermetrics, no root
// tool). Usage is sent only for a single accelerator: ioreg and system_profiler need not list
// several in the same order, so on a Mac with two GPUs none is sent rather than a wrong pairing.
type macGPUs struct{}

func newGPUSource() gpuSource { return macGPUs{} }

func (macGPUs) Read(ctx context.Context) ([]GPUUsage, bool) {
	out, err := inventory.RunTool(ctx, "ioreg", "-r", "-d", "1", "-w", "0", "-c", "IOAccelerator")
	if err != nil {
		return nil, false
	}
	gpus := parseIOAccelerators(out)
	return gpus, len(gpus) == 1
}

func (macGPUs) Watch(context.Context, time.Duration) {}
func (macGPUs) Stop()                                {}
