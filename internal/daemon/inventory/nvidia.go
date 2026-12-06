package inventory

import (
	"strconv"
	"strings"
)

// NvidiaQuery is the nvidia-smi query for the GPUs' fixed facts, one line per GPU in index order.
var NvidiaQuery = []string{"--query-gpu=name,memory.total,driver_version", "--format=csv,noheader,nounits"}

// parseNvidiaGPUs reads NvidiaQuery output. "[N/A]" and similar fields stay empty.
func parseNvidiaGPUs(out string) []GPU {
	var gpus []GPU
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.Split(line, ",")
		if len(fields) != 3 {
			continue
		}
		name := nvidiaField(fields[0])
		if name == "" {
			continue
		}
		gpu := GPU{Name: name, Vendor: "NVIDIA", DriverVersion: nvidiaField(fields[2])}
		if mib, err := strconv.ParseUint(nvidiaField(fields[1]), 10, 64); err == nil {
			gpu.MemoryTotal = mib << 20
		}
		gpus = append(gpus, gpu)
	}
	return gpus
}

// nvidiaField trims a CSV field; nvidia-smi writes "[N/A]" or "[Not Supported]" for what it cannot read.
func nvidiaField(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		return ""
	}
	return s
}
