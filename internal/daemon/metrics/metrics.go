// Package metrics samples machine usage: CPU, memory, disk, network throughput, load and GPU
// utilization and memory. Samples are sent every 60 s, or every 2 s while a dashboard watches
// (MetricsMode). They are never written to Postgres (design section 1, telemetry).
//
// Sampling must cost the machine next to nothing. CPU, memory, disk and network come from the
// kernel through gopsutil without spawning anything. GPUs: NVIDIA through one long-running
// nvidia-smi while a dashboard watches (one spawn per sample otherwise, once a minute); AMD and
// Intel from sysfs; Apple from one ioreg read. Fixed hardware facts are the inventory package's.
package metrics

import (
	"context"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"
)

// Intervals fixed by the design.
const (
	DefaultInterval = 60 * time.Second
	WatchInterval   = 2 * time.Second
)

// GPUUsage is one accelerator's live state. Some GPUs report memory but not utilization (an NVIDIA
// vGPU backed by a MIG slice answers "[N/A]"): UtilizationKnown is false then, and Utilization 0
// means nothing.
type GPUUsage struct {
	Utilization      float64 `json:"utilizationPercent"`
	UtilizationKnown bool    `json:"utilizationKnown"`
	MemoryUsed       uint64  `json:"memoryUsedBytes"`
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
	NetRxPerSec float64     `json:"networkRxBytesPerSec"`
	NetTxPerSec float64     `json:"networkTxBytesPerSec"`
	Disks       []DiskUsage `json:"disks"`
	// GPUs follows the inventory's GPU order. It may be shorter: a GPU whose usage cannot be read
	// ends the list (sources put such GPUs last), so each entry still belongs to its GPU.
	GPUs []GPUUsage `json:"gpus"`
}

// gpuSource reads live GPU usage. watch switches between the dashboard-watching mode (interval
// below DefaultInterval, a long-running reader where the platform needs one) and the idle mode.
type gpuSource interface {
	Read(ctx context.Context) ([]GPUUsage, bool)
	Watch(ctx context.Context, interval time.Duration)
	Stop()
}

// Sampler produces samples at a switchable interval.
type Sampler struct {
	mu       sync.Mutex
	interval time.Duration
	change   chan struct{}
	now      func() time.Time

	gpu      gpuSource
	gpuCount func() int
	nics     func() (rx, tx uint64, ok bool)
	net      rate
}

// NewSampler returns a sampler at the default 60 s interval.
func NewSampler() *Sampler {
	return &Sampler{
		interval: DefaultInterval, change: make(chan struct{}, 1), now: time.Now,
		gpu: newGPUSource(), nics: nicCounters,
	}
}

// SetGPUCount gives the number of GPUs the inventory lists (negative: not known yet). A sample
// that read more GPUs than that sends none, so values never land on the wrong GPU.
func (s *Sampler) SetGPUCount(count func() int) { s.gpuCount = count }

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

// Run calls emit with a sample every interval until ctx ends. A long-running GPU reader runs only
// while the interval is below DefaultInterval and stops with ctx.
func (s *Sampler) Run(ctx context.Context, emit func(Sample)) {
	defer s.gpu.Stop()
	s.gpu.Watch(ctx, s.Interval())
	timer := time.NewTimer(0) // first sample immediately
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.change:
			interval := s.Interval()
			s.gpu.Watch(ctx, interval)
			timer.Reset(interval)
		case <-timer.C:
			emit(s.Sample(ctx))
			timer.Reset(s.Interval())
		}
	}
}

// Sample takes one measurement. The first CPU percentage after start is zero, because gopsutil
// measures against the previous call; so is the first network rate.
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
	if rx, tx, ok := s.nics(); ok {
		out.NetRxPerSec, out.NetTxPerSec = s.net.update(rx, tx, out.At)
	}
	if parts, err := disk.PartitionsWithContext(ctx, false); err == nil {
		for _, p := range parts {
			if u, err := disk.UsageWithContext(ctx, p.Mountpoint); err == nil {
				out.Disks = append(out.Disks, DiskUsage{Mount: p.Mountpoint, UsedBytes: u.Used, TotalBytes: u.Total})
			}
		}
	}
	if gpus, ok := s.gpu.Read(ctx); ok && s.gpuCountMatches(len(gpus)) {
		out.GPUs = gpus
	}
	return out
}

func (s *Sampler) gpuCountMatches(n int) bool {
	if n == 0 || s.gpuCount == nil {
		return n > 0
	}
	want := s.gpuCount()
	return want < 0 || n <= want
}

// rate turns cumulative byte counters into bytes per second between two samples.
type rate struct {
	rx, tx uint64
	at     time.Time
	ok     bool
}

// update returns the throughput since the previous counters. The first call, a counter that went
// backwards (an interface reset or removed) and a zero interval give 0.
func (r *rate) update(rx, tx uint64, at time.Time) (rxPerSec, txPerSec float64) {
	prev := *r
	*r = rate{rx: rx, tx: tx, at: at, ok: true}
	elapsed := at.Sub(prev.at).Seconds()
	if !prev.ok || elapsed <= 0 || rx < prev.rx || tx < prev.tx {
		return 0, 0
	}
	return float64(rx-prev.rx) / elapsed, float64(tx-prev.tx) / elapsed
}

// nicCounters sums the received and sent bytes of the interfaces that carry the machine's own
// traffic (countedNIC): never loopback, and on Linux not bridges and veths, whose packets the
// physical interface already counts.
func nicCounters() (rx, tx uint64, ok bool) {
	counters, err := gnet.IOCounters(true)
	if err != nil {
		return 0, 0, false
	}
	for _, c := range counters {
		if countedNIC(c.Name) {
			rx += c.BytesRecv
			tx += c.BytesSent
			ok = true
		}
	}
	return rx, tx, ok
}
