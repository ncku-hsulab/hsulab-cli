//go:build linux

package metrics

import (
	"context"
	"os/exec"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"
)

// linuxGPUs reads NVIDIA GPUs (when nvidia-smi is installed), then AMD and Intel DRM cards: the
// inventory's order. AMD cards count only when every NVIDIA GPU was read, so the list stays a prefix.
type linuxGPUs struct {
	nvidia *nvidiaSource
	cards  []string
}

func newGPUSource() gpuSource {
	g := &linuxGPUs{cards: inventory.DRMCards("/")}
	if _, err := exec.LookPath("nvidia-smi"); err == nil {
		g.nvidia = newNvidiaSource()
	}
	return g
}

func (g *linuxGPUs) Read(ctx context.Context) ([]GPUUsage, bool) {
	var gpus []GPUUsage
	if g.nvidia != nil {
		nv, ok := g.nvidia.Read(ctx)
		if !ok {
			return nil, false
		}
		gpus = nv
	}
	gpus = append(gpus, readDRM(g.cards)...)
	return gpus, len(gpus) > 0
}

func (g *linuxGPUs) Watch(ctx context.Context, interval time.Duration) {
	if g.nvidia != nil {
		g.nvidia.Watch(ctx, interval)
	}
}

func (g *linuxGPUs) Stop() {
	if g.nvidia != nil {
		g.nvidia.Stop()
	}
}
