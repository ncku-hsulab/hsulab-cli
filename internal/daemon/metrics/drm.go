package metrics

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// readDRM reads AMD cards' live usage from sysfs (gpu_busy_percent, mem_info_vram_used), in the
// inventory's card order, stopping at the first card without them (Intel's driver has neither).
func readDRM(cards []string) []GPUUsage {
	var gpus []GPUUsage
	for _, dev := range cards {
		busy, err1 := readNumber(filepath.Join(dev, "gpu_busy_percent"))
		used, err2 := readNumber(filepath.Join(dev, "mem_info_vram_used"))
		if err1 != nil || err2 != nil {
			break
		}
		gpus = append(gpus, GPUUsage{Utilization: float64(busy), UtilizationKnown: true, MemoryUsed: used})
	}
	return gpus
}

func readNumber(path string) (uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}
