// Package metrics samples machine usage: CPU, memory, disk, network counters, load and GPU
// utilization. Samples are sent every 60 s, or every 2 s while a dashboard watches (MetricsMode).
// They are never written to Postgres (design section 1, telemetry).
package metrics

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"
)

// Intervals fixed by the design.
const (
	DefaultInterval = 60 * time.Second
	WatchInterval   = 2 * time.Second
)

// GPUUsage is one accelerator's live state.
type GPUUsage struct {
	Utilization float64 `json:"utilizationPercent"`
	MemoryUsed  uint64  `json:"memoryUsedBytes"`
	TempC       float64 `json:"temperatureC"`
}

// DiskUsage is one mount's usage.
type DiskUsage struct {
	Mount      string `json:"mount"`
	UsedBytes  uint64 `json:"usedBytes"`
	TotalBytes uint64 `json:"totalBytes"`
}

// Sample is one usage sample.
type Sample struct {
	At          time.Time   `json:"at"`
	CPUPercent  float64     `json:"cpuPercent"`
	MemoryUsed  uint64      `json:"memoryUsedBytes"`
	MemoryTotal uint64      `json:"memoryTotalBytes"`
	Load1       float64     `json:"load1"`
	Load5       float64     `json:"load5"`
	Load15      float64     `json:"load15"`
	NetRxBytes  uint64      `json:"netRxBytes"`
	NetTxBytes  uint64      `json:"netTxBytes"`
	Disks       []DiskUsage `json:"disks"`
	GPUs        []GPUUsage  `json:"gpus"`
}

// Sampler produces samples at a switchable interval.
type Sampler struct {
	mu       sync.Mutex
	interval time.Duration
	change   chan struct{}
	gpuTool  func(ctx context.Context) []GPUUsage
	now      func() time.Time
}

// NewSampler returns a sampler at the default 60 s interval.
func NewSampler() *Sampler {
	return &Sampler{interval: DefaultInterval, change: make(chan struct{}, 1), gpuTool: gpuUsage, now: time.Now}
}

// SetInterval changes the sampling interval (MetricsMode). Values below 1 s are refused.
func (s *Sampler) SetInterval(d time.Duration) bool {
	if d < time.Second {
		return false
	}
	s.mu.Lock()
	s.interval = d
	s.mu.Unlock()
	select {
	case s.change <- struct{}{}:
	default:
	}
	return true
}

// Interval returns the current interval.
func (s *Sampler) Interval() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.interval
}

// Run calls emit with a sample every interval until ctx ends.
func (s *Sampler) Run(ctx context.Context, emit func(Sample)) {
	timer := time.NewTimer(0) // first sample immediately
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.change:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(s.Interval())
		case <-timer.C:
			emit(s.Sample(ctx))
			timer.Reset(s.Interval())
		}
	}
}

// Sample takes one measurement. The first CPU percentage after start is zero, because gopsutil
// measures against the previous call.
func (s *Sampler) Sample(ctx context.Context) Sample {
	out := Sample{At: s.now().UTC(), Disks: []DiskUsage{}, GPUs: []GPUUsage{}}
	if pct, err := cpu.PercentWithContext(ctx, 0, false); err == nil && len(pct) > 0 {
		out.CPUPercent = pct[0]
	}
	if v, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		out.MemoryUsed, out.MemoryTotal = v.Used, v.Total
	}
	if l, err := load.AvgWithContext(ctx); err == nil {
		out.Load1, out.Load5, out.Load15 = l.Load1, l.Load5, l.Load15
	}
	if io, err := gnet.IOCountersWithContext(ctx, false); err == nil && len(io) > 0 {
		out.NetRxBytes, out.NetTxBytes = io[0].BytesRecv, io[0].BytesSent
	}
	if parts, err := disk.PartitionsWithContext(ctx, false); err == nil {
		for _, p := range parts {
			if u, err := disk.UsageWithContext(ctx, p.Mountpoint); err == nil {
				out.Disks = append(out.Disks, DiskUsage{Mount: p.Mountpoint, UsedBytes: u.Used, TotalBytes: u.Total})
			}
		}
	}
	out.GPUs = s.gpuTool(ctx)
	return out
}

// gpuUsage reads utilization, memory and temperature from nvidia-smi. Hosts without it report none.
func gpuUsage(ctx context.Context) []GPUUsage {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := runNvidiaSMI(ctx)
	if err != nil {
		return []GPUUsage{}
	}
	gpus := []GPUUsage{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.Split(line, ",")
		if len(fields) != 3 {
			continue
		}
		util, _ := strconv.ParseFloat(strings.TrimSpace(fields[0]), 64)
		mib, _ := strconv.ParseUint(strings.TrimSpace(fields[1]), 10, 64)
		temp, _ := strconv.ParseFloat(strings.TrimSpace(fields[2]), 64)
		gpus = append(gpus, GPUUsage{Utilization: util, MemoryUsed: mib << 20, TempC: temp})
	}
	return gpus
}

// runNvidiaSMI is replaced in tests.
var runNvidiaSMI = func(ctx context.Context) (string, error) {
	return inventory.RunTool(ctx, "nvidia-smi", "--query-gpu=utilization.gpu,memory.used,temperature.gpu", "--format=csv,noheader,nounits")
}
