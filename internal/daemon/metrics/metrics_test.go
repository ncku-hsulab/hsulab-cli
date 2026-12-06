package metrics

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestRate(t *testing.T) {
	var r rate
	at := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	if rx, tx := r.update(1000, 500, at); rx != 0 || tx != 0 {
		t.Fatal("the first sample has no baseline")
	}
	if rx, tx := r.update(21000, 4500, at.Add(2*time.Second)); rx != 10000 || tx != 2000 {
		t.Fatalf("bytes per second over 2 s: %v %v", rx, tx)
	}
	if rx, tx := r.update(100, 5000, at.Add(4*time.Second)); rx != 0 || tx != 0 {
		t.Fatal("a counter that went back (interface reset) gives 0, not a huge number")
	}
	if rx, _ := r.update(160, 5000, at.Add(4*time.Second)); rx != 0 {
		t.Fatal("no time passed: 0")
	}
	if rx, _ := r.update(760, 5000, at.Add(64*time.Second)); rx != 10 {
		t.Fatalf("60 s cadence: %v", rx)
	}
}

func f64(v float64) *float64 { return &v }
func u32(v uint32) *uint32   { return &v }

func TestNvidiaParsing(t *testing.T) {
	got := parseNvidiaOutput("0, 45, 1024, 54, 251.30, 450.00, 2520\n" +
		// gpu-lab's vGPU (2026-12-06): utilization, temperature and power [N/A], the clock known.
		"1, [N/A], 2048, [N/A], [N/A], [N/A], 1785\n" +
		"2, 3, [N/A], 40, 20, 300, 900\n" +
		"3, 9, 10, [Not Supported], 30, [Unknown Error], [N/A]\n" +
		"4, 9, 10\nbad line\n")
	want0 := GPUUsage{
		Utilization: 45, UtilizationKnown: true, MemoryUsed: 1024 << 20,
		TemperatureC: f64(54), PowerW: f64(251.3), PowerLimitW: f64(450), SMClockMHz: u32(2520),
	}
	want1 := GPUUsage{MemoryUsed: 2048 << 20, SMClockMHz: u32(1785)}
	if len(got) != 3 || !reflect.DeepEqual(got[0], want0) || !reflect.DeepEqual(got[1], want1) {
		t.Fatalf("readings; a vGPU's [N/A] values are unknown, its memory and clock kept: %+v", got)
	}
	if g := got[3]; g.TemperatureC != nil || g.PowerLimitW != nil || g.SMClockMHz != nil || *g.PowerW != 30 {
		t.Fatalf("[Not Supported] and [Unknown Error] are unknown, not 0: %+v", g)
	}
	if p := prefix(got); len(p) != 2 {
		t.Fatalf("GPU 2 unknown ends the list, so GPU 3's values do not land on GPU 2: %+v", p)
	}
}

const ioreg = `+-o AGXAcceleratorG17G  <class AGXAcceleratorG17G, id 0x100000466, registered, matched, active, busy 0 (4951 ms), retain 103>
    {
      "IOClass" = "AGXAcceleratorG17G"
      "PerformanceStatistics" = {"In use system memory (driver)"=0,"Alloc system memory"=10723983360,"Tiler Utilization %"=36,"Renderer Utilization %"=49,"Device Utilization %"=49,"In use system memory"=1097990144}
      "IORegistryEntryID" = 4294968422
    }
`

func TestIOAccelerators(t *testing.T) {
	got := parseIOAccelerators(ioreg)
	if !reflect.DeepEqual(got, []GPUUsage{{Utilization: 49, UtilizationKnown: true, MemoryUsed: 1097990144}}) {
		t.Fatalf("ioreg %+v", got)
	}
	if got := parseIOAccelerators(`"PerformanceStatistics" = {"Tiler Utilization %"=3}`); len(got) != 0 {
		t.Fatal("an accelerator without device utilization is left out")
	}
}

func TestReadDRM(t *testing.T) {
	root := t.TempDir()
	amd, intel := filepath.Join(root, "card0/device"), filepath.Join(root, "card1/device")
	amd2 := filepath.Join(root, "card2/device")
	for path, content := range map[string]string{
		filepath.Join(amd, "gpu_busy_percent"):            "37\n",
		filepath.Join(amd, "mem_info_vram_used"):          "4294967296\n",
		filepath.Join(amd, "hwmon/hwmon3/temp1_input"):    "61000\n",
		filepath.Join(amd, "hwmon/hwmon3/power1_average"): "212000000\n",
		filepath.Join(amd, "hwmon/hwmon3/power1_cap"):     "300000000\n",
		filepath.Join(amd, "pp_dpm_sclk"):                 "0: 500Mhz\n1: 2100Mhz *\n2: 2500Mhz\n",
		// A card without hwmon or DPM levels: those values are unknown, the usage still read.
		filepath.Join(amd2, "gpu_busy_percent"):   "5\n",
		filepath.Join(amd2, "mem_info_vram_used"): "1024\n",
		filepath.Join(intel, "vendor"):            "0x8086\n",
	} {
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, []byte(content), 0o600)
	}
	want := []GPUUsage{
		{
			Utilization: 37, UtilizationKnown: true, MemoryUsed: 4 << 30,
			TemperatureC: f64(61), PowerW: f64(212), PowerLimitW: f64(300), SMClockMHz: u32(2100),
		},
		{Utilization: 5, UtilizationKnown: true, MemoryUsed: 1024},
	}
	if got := readDRM([]string{amd, amd2, intel}); !reflect.DeepEqual(got, want) {
		t.Fatalf("AMD read, Intel (no counters) ends the list: %+v", got)
	}
}

// fakeSMI is nvidia-smi -lms: the test writes its lines and ends it.
type fakeSMI struct {
	mu      sync.Mutex
	procs   []*io.PipeWriter
	args    [][]string
	fail    bool
	started chan struct{}
}

func (f *fakeSMI) start(ctx context.Context, _ string, args ...string) (io.ReadCloser, func() error, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.args = append(f.args, args)
	defer func() { f.started <- struct{}{} }()
	if f.fail {
		return nil, nil, errors.New("exec: nvidia-smi: not found")
	}
	r, w := io.Pipe()
	f.procs = append(f.procs, w)
	go func() {
		<-ctx.Done()
		_ = w.Close()
	}()
	return r, func() error { return nil }, nil
}

func (f *fakeSMI) last() *io.PipeWriter {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.procs[len(f.procs)-1]
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Watching starts one nvidia-smi -lms and reads its latest lines; idle runs it once per sample;
// the stream stops when watching ends; a dying stream restarts after a backoff, never in a loop.
func TestNvidiaStream(t *testing.T) {
	fake := &fakeSMI{started: make(chan struct{}, 100)}
	once := 0
	n := newNvidiaSource()
	n.start = fake.start
	n.runOnce = func(context.Context) (string, error) { once++; return "0, 5, 100, 40, 50, 300, 1500\n", nil }
	n.minBackoff, n.maxBackoff = 20*time.Millisecond, 40*time.Millisecond
	ctx := context.Background()

	if got, ok := n.Read(ctx); !ok || once != 1 || got[0].Utilization != 5 {
		t.Fatalf("idle reads once per sample: %v %d", got, once)
	}

	n.Watch(ctx, WatchInterval)
	<-fake.started
	if want := []string{nvidiaFields, "--format=csv,noheader,nounits", "-lms", "2000"}; !reflect.DeepEqual(fake.args[0], want) {
		t.Fatalf("args %v", fake.args[0])
	}
	n.Watch(ctx, WatchInterval) // same interval: no second process
	_, _ = io.WriteString(fake.last(), "0, 80, 2048, 70, 300.5, 350, 1980\n1, 20, 1024, 50, 90, 350, 1200\n")
	waitFor(t, func() bool { got, ok := n.Read(ctx); return ok && len(got) == 2 })
	if got, _ := n.Read(ctx); got[0].Utilization != 80 || got[0].MemoryUsed != 2048<<20 ||
		*got[0].TemperatureC != 70 || *got[0].PowerW != 300.5 || *got[0].SMClockMHz != 1980 || once != 1 {
		t.Fatalf("streamed readings, no extra spawn: %+v %d", got, once)
	}

	// The process dies: restarted after the backoff.
	_ = fake.last().Close()
	select {
	case <-fake.started:
	case <-time.After(time.Second):
		t.Fatal("not restarted")
	}
	// Starting fails from now on: retries are spaced by the backoff (≤ 1 per 20 ms), not a spin.
	fake.mu.Lock()
	fake.fail = true
	fake.mu.Unlock()
	_ = fake.last().Close()
	time.Sleep(200 * time.Millisecond)
	n.mu.Lock()
	starts := n.starts
	n.mu.Unlock()
	if starts > 10 {
		t.Fatalf("%d starts in 200 ms: the retry spins", starts)
	}

	n.Watch(ctx, DefaultInterval)
	if n.cancel != nil {
		t.Fatal("watching ended: the stream stops")
	}
	if _, ok := n.Read(ctx); !ok || once != 2 {
		t.Fatal("idle again: one run per sample")
	}
	n.Stop() // idempotent
}

// Stale stream readings (nvidia-smi hung) are not reported as current.
func TestNvidiaStale(t *testing.T) {
	n := newNvidiaSource()
	clock := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	n.now = func() time.Time { return clock }
	n.cancel, n.interval = func() {}, WatchInterval
	n.latest = map[int]reading{0: {GPUUsage{Utilization: 50, UtilizationKnown: true, MemoryUsed: 1}, clock}}
	if _, ok := n.Read(context.Background()); !ok {
		t.Fatal("fresh")
	}
	clock = clock.Add(7 * time.Second)
	if _, ok := n.Read(context.Background()); ok {
		t.Fatal("older than three intervals is unknown")
	}
}

type fakeGPU struct {
	gpus    []GPUUsage
	watched []time.Duration
}

func (f *fakeGPU) Read(context.Context) ([]GPUUsage, bool)  { return f.gpus, len(f.gpus) > 0 }
func (f *fakeGPU) Watch(_ context.Context, d time.Duration) { f.watched = append(f.watched, d) }
func (f *fakeGPU) Stop()                                    {}

func TestSamplerGPUsAndNetwork(t *testing.T) {
	gpu := &fakeGPU{gpus: []GPUUsage{{Utilization: 10, UtilizationKnown: true, MemoryUsed: 1}, {Utilization: 20, UtilizationKnown: true, MemoryUsed: 2}}}
	rx, tx := uint64(0), uint64(0)
	clock := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	s := &Sampler{
		interval: DefaultInterval, change: make(chan struct{}, 1), now: func() time.Time { return clock },
		gpu: gpu, nics: func() ([]nicCounter, bool) {
			return []nicCounter{{name: "eth0", rx: rx, tx: tx, counted: true}}, true
		},
	}
	inventoryGPUs := 2
	s.SetGPUCount(func() int { return inventoryGPUs })

	if got := s.Sample(context.Background()); len(got.GPUs) != 2 || got.NetRxPerSec != 0 {
		t.Fatalf("first sample: %+v", got)
	}
	clock, rx, tx = clock.Add(2*time.Second), 4000, 2000
	if got := s.Sample(context.Background()); got.NetRxPerSec != 2000 || got.NetTxPerSec != 1000 {
		t.Fatalf("network rate: %v %v", got.NetRxPerSec, got.NetTxPerSec)
	}
	inventoryGPUs = 1
	if got := s.Sample(context.Background()); len(got.GPUs) != 0 {
		t.Fatal("more GPUs read than the inventory lists: none sent")
	}
	inventoryGPUs = 3
	if got := s.Sample(context.Background()); len(got.GPUs) != 2 {
		t.Fatal("a prefix of the inventory's GPUs is sent")
	}

	// Run tells the source when watching starts and ends.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, func(Sample) {}); close(done) }()
	s.SetInterval(WatchInterval)
	s.SetInterval(DefaultInterval)
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-done
	// Run may start before, between or after the two changes (the change channel holds one).
	valid := [][]time.Duration{
		{DefaultInterval, WatchInterval, DefaultInterval},
		{DefaultInterval, DefaultInterval},
		{WatchInterval, DefaultInterval},
		{WatchInterval, WatchInterval, DefaultInterval},
	}
	if !slices.ContainsFunc(valid, func(want []time.Duration) bool { return reflect.DeepEqual(gpu.watched, want) }) {
		t.Fatalf("watch calls %v", gpu.watched)
	}
}

// Per-interface rates: loopback and veths left out, idle interfaces left out, busiest first,
// at most MaxInterfaces; the totals count only the counted interfaces; an interface's first
// sample (no baseline) and a vanished interface are not reported.
func TestSamplerInterfaces(t *testing.T) {
	clock := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var counters []nicCounter
	s := &Sampler{
		interval: DefaultInterval, change: make(chan struct{}, 1), now: func() time.Time { return clock },
		gpu: &fakeGPU{}, nics: func() ([]nicCounter, bool) { return counters, true },
	}
	base := func(mul uint64) []nicCounter {
		out := []nicCounter{
			{name: loopbackName, rx: 1000 * mul, tx: 1000 * mul},
			{name: "eth0", rx: 400 * mul, tx: 100 * mul, counted: true},
			{name: "idle0", rx: 7, tx: 7},
		}
		for i := range MaxInterfaces + 2 {
			out = append(out, nicCounter{name: fmt.Sprintf("tun%02d", i), rx: uint64(i+1) * mul})
		}
		return out
	}
	counters = base(1)
	if got := s.Sample(context.Background()); len(got.Interfaces) != 0 {
		t.Fatalf("first sample has no baseline: %+v", got.Interfaces)
	}
	clock, counters = clock.Add(time.Second), base(3)
	got := s.Sample(context.Background())
	if got.NetRxPerSec != 800 || got.NetTxPerSec != 200 {
		t.Fatalf("totals count eth0 only: %v %v", got.NetRxPerSec, got.NetTxPerSec)
	}
	if len(got.Interfaces) != MaxInterfaces || got.Interfaces[0] != (InterfaceRate{"eth0", 800, 200}) ||
		got.Interfaces[1].Name != "tun09" {
		t.Fatalf("busiest first, capped: %+v", got.Interfaces)
	}
	for _, i := range got.Interfaces {
		if i.Name == loopbackName || i.Name == "idle0" {
			t.Fatalf("%s listed", i.Name)
		}
	}
	// eth0 goes away and comes back: its first sample after returning has no baseline.
	clock, counters = clock.Add(time.Second), base(3)[:1]
	_ = s.Sample(context.Background())
	clock, counters = clock.Add(time.Second), base(5)
	for _, i := range s.Sample(context.Background()).Interfaces {
		if i.Name == "eth0" {
			t.Fatal("a returning interface has no baseline yet")
		}
	}
}

// The platform's real counters, memory and load: no field reported as a false 0 by mistake.
func TestSampleLocal(t *testing.T) {
	s := NewSampler()
	s.gpu = &fakeGPU{}
	got := s.Sample(context.Background())
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if got.Load == nil || got.Swap == nil || got.MemoryCache == nil || *got.MemoryCache == 0 {
			t.Fatalf("load, swap and cache are readable here: %+v %+v %v", got.Load, got.Swap, got.MemoryCache)
		}
		if got.Swap.Used > got.Swap.Total {
			t.Fatalf("swap %+v", got.Swap)
		}
	}
}
