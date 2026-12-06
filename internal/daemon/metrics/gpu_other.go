//go:build !linux && !darwin

package metrics

import (
	"context"
	"os/exec"
	"time"
)

// otherGPUs reads NVIDIA GPUs where nvidia-smi is installed (Windows).
type otherGPUs struct{ nvidia *nvidiaSource }

func newGPUSource() gpuSource {
	if _, err := exec.LookPath("nvidia-smi"); err != nil {
		return otherGPUs{}
	}
	return otherGPUs{newNvidiaSource()}
}

func (g otherGPUs) Read(ctx context.Context) ([]GPUUsage, bool) {
	if g.nvidia == nil {
		return nil, false
	}
	return g.nvidia.Read(ctx)
}

func (g otherGPUs) Watch(ctx context.Context, interval time.Duration) {
	if g.nvidia != nil {
		g.nvidia.Watch(ctx, interval)
	}
}

func (g otherGPUs) Stop() {
	if g.nvidia != nil {
		g.nvidia.Stop()
	}
}
