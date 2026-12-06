package metrics

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// readDRM reads AMD cards' live usage from sysfs (gpu_busy_percent, mem_info_vram_used), in the
// inventory's card order, stopping at the first card without them (Intel's driver has neither).
// Temperature, power and the shader clock come from the card's hwmon and pp_dpm_sclk where the
// driver exposes them; file reads only.
func readDRM(cards []string) []GPUUsage {
	var gpus []GPUUsage
	for _, dev := range cards {
		busy, err1 := readNumber(filepath.Join(dev, "gpu_busy_percent"))
		used, err2 := readNumber(filepath.Join(dev, "mem_info_vram_used"))
		if err1 != nil || err2 != nil {
			break
		}
		u := GPUUsage{Utilization: float64(busy), UtilizationKnown: true, MemoryUsed: used}
		if hwmons, _ := filepath.Glob(filepath.Join(dev, "hwmon", "hwmon*")); len(hwmons) > 0 {
			hw := hwmons[0]
			u.TemperatureC = scaled(hw, 1000, "temp1_input")
			u.PowerW = scaled(hw, 1e6, "power1_average", "power1_input")
			u.PowerLimitW = scaled(hw, 1e6, "power1_cap")
		}
		u.SMClockMHz = activeClock(filepath.Join(dev, "pp_dpm_sclk"))
		gpus = append(gpus, u)
	}
	return gpus
}

// scaled reads the first of names that holds a number, divided by unit (millidegrees, microwatts).
func scaled(dir string, unit float64, names ...string) *float64 {
	for _, name := range names {
		if n, err := readNumber(filepath.Join(dir, name)); err == nil {
			v := float64(n) / unit
			return &v
		}
	}
	return nil
}

// activeClock reads the level marked "*" in pp_dpm_sclk ("1: 2100Mhz *").
func activeClock(path string) *uint32 {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasSuffix(strings.TrimSpace(line), "*") {
			continue
		}
		_, rest, ok := strings.Cut(line, ":")
		if !ok {
			return nil
		}
		value := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "*"))
		value = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(value)), "mhz")
		mhz, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return nil
		}
		v := uint32(mhz)
		return &v
	}
	return nil
}

func readNumber(path string) (uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}
