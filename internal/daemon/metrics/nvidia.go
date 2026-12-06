package metrics

import (
	"bufio"
	"context"
	"io"
	"math"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"
)

// nvidiaFields is the live query: index (to place each line), utilization, memory used, then
// temperature, power draw, power limit and SM clock. One query, one process: the extra
// fields cost nothing beyond the bytes of the line. Every field has been queryable since long
// before the oldest driver hsulabd supports.
const nvidiaFields = "--query-gpu=index,utilization.gpu,memory.used,temperature.gpu,power.draw,power.limit,clocks.sm"

// nvidiaColumns is the number of comma-separated values on each line of nvidiaFields.
const nvidiaColumns = 7

// starter starts a long-running process and returns its standard output and the wait function.
// Replaced in tests.
type starter func(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error)

func execStart(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // fixed tool with fixed arguments
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return out, cmd.Wait, nil
}

// nvidiaSource reads NVIDIA GPUs. Idle (60 s), it runs nvidia-smi once per sample. While a
// dashboard watches, one nvidia-smi runs with -lms at the sampling interval and the sampler takes
// its latest lines: no process start and driver initialization every 2 s. The stream stops when
// the watching ends; if it dies, it is restarted after a backoff that doubles to maxBackoff.
type nvidiaSource struct {
	start      starter
	runOnce    func(ctx context.Context) (string, error)
	now        func() time.Time
	minBackoff time.Duration
	maxBackoff time.Duration

	mu       sync.Mutex
	interval time.Duration // streaming interval; 0 while idle
	cancel   context.CancelFunc
	done     chan struct{}
	latest   map[int]reading
	starts   int // stream starts, for tests and the measurements
}

type reading struct {
	usage GPUUsage
	at    time.Time
}

func newNvidiaSource() *nvidiaSource {
	return &nvidiaSource{
		start: execStart,
		runOnce: func(ctx context.Context) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return inventory.RunTool(ctx, "nvidia-smi", nvidiaFields, "--format=csv,noheader,nounits")
		},
		now: time.Now, minBackoff: 2 * time.Second, maxBackoff: time.Minute,
	}
}

// Watch starts the stream for an interval below DefaultInterval (restarting it when the interval
// changed) and stops it otherwise.
func (n *nvidiaSource) Watch(ctx context.Context, interval time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if interval >= DefaultInterval {
		n.stopLocked()
		return
	}
	if n.cancel != nil && n.interval == interval {
		return
	}
	n.stopLocked()
	sctx, cancel := context.WithCancel(ctx)
	n.interval, n.cancel, n.done, n.latest = interval, cancel, make(chan struct{}), map[int]reading{}
	go n.loop(sctx, interval, n.done)
}

// Stop ends the stream and waits for nvidia-smi to exit.
func (n *nvidiaSource) Stop() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.stopLocked()
}

func (n *nvidiaSource) stopLocked() {
	if n.cancel == nil {
		return
	}
	n.cancel()
	done := n.done
	n.cancel, n.done, n.interval = nil, nil, 0
	// The loop takes mu to store readings; let it finish without it.
	n.mu.Unlock()
	<-done
	n.mu.Lock()
}

func (n *nvidiaSource) loop(ctx context.Context, interval time.Duration, done chan struct{}) {
	defer close(done)
	backoff := n.minBackoff
	for {
		if n.stream(ctx, interval) {
			backoff = n.minBackoff
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, n.maxBackoff)
	}
}

// stream runs nvidia-smi until it exits or ctx ends, and reports whether it gave any reading.
func (n *nvidiaSource) stream(ctx context.Context, interval time.Duration) bool {
	n.mu.Lock()
	n.starts++
	n.mu.Unlock()
	out, wait, err := n.start(ctx, "nvidia-smi", nvidiaFields, "--format=csv,noheader,nounits",
		"-lms", strconv.FormatInt(interval.Milliseconds(), 10))
	if err != nil {
		return false
	}
	got := false
	scan := bufio.NewScanner(out)
	for scan.Scan() {
		index, usage, ok := parseNvidiaLine(scan.Text())
		if !ok {
			continue
		}
		got = true
		n.mu.Lock()
		if n.latest != nil {
			n.latest[index] = reading{usage, n.now()}
		}
		n.mu.Unlock()
	}
	_ = out.Close()
	_ = wait()
	return got
}

// Read returns the GPUs' usage in index order, stopping at the first GPU without a value. While
// streaming it takes readings at most three intervals old; idle, it runs nvidia-smi once.
func (n *nvidiaSource) Read(ctx context.Context) ([]GPUUsage, bool) {
	n.mu.Lock()
	streaming, interval := n.cancel != nil, n.interval
	var fresh map[int]GPUUsage
	if streaming {
		fresh = map[int]GPUUsage{}
		for i, r := range n.latest {
			if n.now().Sub(r.at) <= 3*interval {
				fresh[i] = r.usage
			}
		}
	}
	n.mu.Unlock()
	if !streaming {
		out, err := n.runOnce(ctx)
		if err != nil {
			return nil, false
		}
		fresh = parseNvidiaOutput(out)
	}
	gpus := prefix(fresh)
	return gpus, len(gpus) > 0
}

// prefix lists readings from index 0 up to the first missing one.
func prefix(byIndex map[int]GPUUsage) []GPUUsage {
	indexes := make([]int, 0, len(byIndex))
	for i := range byIndex {
		indexes = append(indexes, i)
	}
	sort.Ints(indexes)
	out := []GPUUsage{}
	for want, i := range indexes {
		if i != want {
			break
		}
		out = append(out, byIndex[i])
	}
	return out
}

func parseNvidiaOutput(out string) map[int]GPUUsage {
	byIndex := map[int]GPUUsage{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if i, u, ok := parseNvidiaLine(line); ok {
			byIndex[i] = u
		}
	}
	return byIndex
}

// parseNvidiaLine reads "0, 45, 1234, 54, 251.30, 450.00, 2520" (index, %, MiB, °C, W, W, MHz).
// A GPU without memory used is left out; any other "[N/A]" or "[Not Supported]" (a MIG-backed
// vGPU answers it for utilization, temperature and power) leaves that value unknown.
func parseNvidiaLine(line string) (int, GPUUsage, bool) {
	fields := strings.Split(line, ",")
	if len(fields) != nvidiaColumns {
		return 0, GPUUsage{}, false
	}
	index, err1 := strconv.Atoi(strings.TrimSpace(fields[0]))
	mib, err2 := strconv.ParseUint(strings.TrimSpace(fields[2]), 10, 64)
	if err1 != nil || err2 != nil {
		return 0, GPUUsage{}, false
	}
	u := GPUUsage{MemoryUsed: mib << 20}
	if util, err := strconv.ParseFloat(strings.TrimSpace(fields[1]), 64); err == nil {
		u.Utilization, u.UtilizationKnown = util, true
	}
	u.TemperatureC = parseFloat(fields[3])
	u.PowerW = parseFloat(fields[4])
	u.PowerLimitW = parseFloat(fields[5])
	if mhz, err := strconv.ParseUint(strings.TrimSpace(fields[6]), 10, 32); err == nil {
		v := uint32(mhz)
		u.SMClockMHz = &v
	}
	return index, u, true
}

// parseFloat reads a finite number, or nil for "[N/A]" and the like.
func parseFloat(field string) *float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(field), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return nil
	}
	return &v
}
