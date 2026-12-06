//go:build !darwin

package inventory

import "context"

// nvidiaGPUs lists NVIDIA GPUs through nvidia-smi. No tool or no driver yields none.
func nvidiaGPUs(ctx context.Context) []GPU {
	out, err := RunTool(ctx, "nvidia-smi", NvidiaQuery...)
	if err != nil {
		return nil
	}
	return parseNvidiaGPUs(out)
}
