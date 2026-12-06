package metrics

import (
	"regexp"
	"strconv"
)

var (
	ioregStats       = regexp.MustCompile(`"PerformanceStatistics" = \{([^}]*)\}`)
	ioregUtilization = regexp.MustCompile(`"Device Utilization %"=(\d+)`)
	ioregMemory      = regexp.MustCompile(`"In use system memory"=(\d+)`)
)

// parseIOAccelerators reads `ioreg -r -d 1 -w 0 -c IOAccelerator`: each accelerator's device
// utilization and the memory it has in use. An accelerator missing either is left out.
func parseIOAccelerators(out string) []GPUUsage {
	var gpus []GPUUsage
	for _, m := range ioregStats.FindAllStringSubmatch(out, -1) {
		util := ioregUtilization.FindStringSubmatch(m[1])
		used := ioregMemory.FindStringSubmatch(m[1])
		if util == nil || used == nil {
			continue
		}
		pct, err1 := strconv.ParseFloat(util[1], 64)
		bytes, err2 := strconv.ParseUint(used[1], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		gpus = append(gpus, GPUUsage{Utilization: pct, UtilizationKnown: true, MemoryUsed: bytes})
	}
	return gpus
}
