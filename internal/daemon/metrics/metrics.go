// Package metrics samples machine usage: CPU, memory, swap and file cache, disk, network
// throughput (in total and per interface), load and GPU utilization, memory, temperature, power and
// clock. Samples are sent every 60 s, or every 2 s while a dashboard watches
// (MetricsMode). They are never written to Postgres (design section 1, telemetry).
//
// Sampling must cost the machine next to nothing. CPU, memory, disk and network come from the
// kernel through gopsutil, /proc, /sys and sysctl without spawning anything. GPUs: NVIDIA through
// one long-running nvidia-smi while a dashboard watches (one spawn per sample otherwise, once a
// minute), every field in the same query; AMD and Intel from sysfs; Apple from one ioreg read.
// Fixed hardware facts are the inventory package's.
//
// A value the machine cannot read is nil (sent unset), never 0.
package metrics

import (
	"cmp"
	"context"
	"runtime"
	"slices"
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
	// Nil when the GPU does not report them (a vGPU answers "[N/A]"; Apple has none).
	TemperatureC *float64 `json:"temperatureCelsius,omitempty"`
	PowerW       *float64 `json:"powerWatts,omitempty"`
	PowerLimitW  *float64 `json:"powerLimitWatts,omitempty"`
	SMClockMHz   *uint32  `json:"smClockMhz,omitempty"`
}

// LoadAverage is the 1, 5 and 15 minute load average.
type LoadAverage struct {
	One, Five, Fifteen float64
}

// SwapUsage is swap in use and configured; a machine without swap has both 0.
type SwapUsage struct {
	Used, Total uint64
}

// InterfaceRate is one interface's throughput since the previous sample.
type InterfaceRate struct {
	Name     string  `json:"name"`
	RxPerSec float64 `json:"rxBytesPerSec"`
	TxPerSec float64 `json:"txBytesPerSec"`
}

// nicCounter is one interface's cumulative byte counters. Counted interfaces make up the totals.
type nicCounter struct {
	name    string
	rx, tx  uint64
	counted bool
}

// MaxInterfaces caps the per-interface list (busiest first).
const MaxInterfaces = 8

// DiskUsage is one mount's usage.
type DiskUsage struct {
	Mount      string `json:"mount"`
	UsedBytes  uint64 `json:"usedBytes"`
	TotalBytes uint64 `json:"totalBytes"`
}

// Sample is one usage sample.
type Sample struct {
	At          time.Time `json:"at"`
	CPUPercent  float64   `json:"cpuPercent"`
	MemoryUsed  uint64    `json:"memoryUsedBytes"`
	MemoryTotal uint64    `json:"memoryTotalBytes"`
	// Nil where unknown: load on Windows, swap or cache where the platform does not say.
	Load        *LoadAverage `json:"load,omitempty"`
	Swap        *SwapUsage   `json:"swap,omitempty"`
	MemoryCache *uint64      `json:"memoryCacheBytes,omitempty"`
	NetRxPerSec float64      `json:"networkRxBytesPerSec"`
	NetTxPerSec float64      `json:"networkTxBytesPerSec"`
	// Interfaces that moved bytes since the previous sample, busiest first, at most MaxInterfaces.
	Interfaces []InterfaceRate `json:"interfaces"`
	Disks      []DiskUsage     `json:"disks"`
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
	nics     func() ([]nicCounter, bool)
	net      rate
	perNIC   map[string]*rate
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
	out := Sample{At: s.now().UTC(), Disks: []DiskUsage{}, GPUs: []GPUUsage{}, Interfaces: []InterfaceRate{}}
	if pct, err := cpu.PercentWithContext(ctx, 0, false); err == nil && len(pct) > 0 {
		out.CPUPercent = pct[0]
	}
	if v, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		out.MemoryUsed, out.MemoryTotal = v.Used, v.Total
		out.Swap, out.MemoryCache = memoryExtras(ctx, v)
	}
	// Windows has no load average (gopsutil only estimates one): unset rather than a guess.
	if runtime.GOOS != "windows" {
		if l, err := load.AvgWithContext(ctx); err == nil {
			out.Load = &LoadAverage{l.Load1, l.Load5, l.Load15}
		}
	}
	if counters, ok := s.nics(); ok {
		var rx, tx uint64
		counted := false
		for _, c := range counters {
			if c.counted {
				rx += c.rx
				tx += c.tx
				counted = true
			}
		}
		if counted {
			out.NetRxPerSec, out.NetTxPerSec = s.net.update(rx, tx, out.At)
		}
		out.Interfaces = s.interfaceRates(counters, out.At)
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

// interfaceRates turns per-interface counters into rates: listed interfaces (no loopback, no
// container veths) that moved bytes, busiest first, at most MaxInterfaces. An interface's first
// sample has no baseline and is left out; interfaces that disappeared are forgotten.
func (s *Sampler) interfaceRates(counters []nicCounter, at time.Time) []InterfaceRate {
	seen := make(map[string]*rate, len(counters))
	out := []InterfaceRate{}
	for _, c := range counters {
		if !listedNIC(c.name) {
			continue
		}
		r := s.perNIC[c.name]
		if r == nil {
			r = &rate{}
		}
		seen[c.name] = r
		rx, tx := r.update(c.rx, c.tx, at)
		if rx > 0 || tx > 0 {
			out = append(out, InterfaceRate{Name: c.name, RxPerSec: rx, TxPerSec: tx})
		}
	}
	s.perNIC = seen
	slices.SortFunc(out, func(a, b InterfaceRate) int {
		if c := cmp.Compare(b.RxPerSec+b.TxPerSec, a.RxPerSec+a.TxPerSec); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	if len(out) > MaxInterfaces {
		out = out[:MaxInterfaces]
	}
	return out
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

// nicCounters reads every interface's received and sent bytes in one call (/proc/net/dev on
// Linux, one sysctl on macOS). The totals count only the interfaces that carry the machine's own
// traffic (countedNIC): never loopback, and on Linux not bridges and veths, whose packets the
// physical interface already counts.
func nicCounters() ([]nicCounter, bool) {
	counters, err := gnet.IOCounters(true)
	if err != nil {
		return nil, false
	}
	out := make([]nicCounter, 0, len(counters))
	for _, c := range counters {
		out = append(out, nicCounter{name: c.Name, rx: c.BytesRecv, tx: c.BytesSent, counted: countedNIC(c.Name)})
	}
	return out, true
}
