//go:build !linux && !darwin

package inventory

import "context"

// platformHardware adds NVIDIA GPUs where nvidia-smi is installed (Windows); the rest stays
// unknown on these platforms.
func platformHardware(ctx context.Context, inv *Inventory) {
	inv.GPUs = append(inv.GPUs, nvidiaGPUs(ctx)...)
}
