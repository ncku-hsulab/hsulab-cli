package metrics

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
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

func TestNvidiaParsing(t *testing.T) {
	got := parseNvidiaOutput("0, 45, 1024\n1, [N/A], 2048\n2, 3, [N/A]\n3, 9, 10\nbad line\n")
	if len(got) != 3 || got[0] != (GPUUsage{45, true, 1024 << 20}) || got[1] != (GPUUsage{0, false, 2048 << 20}) {
		t.Fatalf("readings; a vGPU's [N/A] utilization is unknown, its memory kept: %+v", got)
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
	if !reflect.DeepEqual(got, []GPUUsage{{49, true, 1097990144}}) {
		t.Fatalf("ioreg %+v", got)
	}
	if got := parseIOAccelerators(`"PerformanceStatistics" = {"Tiler Utilization %"=3}`); len(got) != 0 {
		t.Fatal("an accelerator without device utilization is left out")
	}
}

func TestReadDRM(t *testing.T) {
	root := t.TempDir()
	amd, intel := filepath.Join(root, "card0/device"), filepath.Join(root, "card1/device")
	for path, content := range map[string]string{
		filepath.Join(amd, "gpu_busy_percent"):   "37\n",
		filepath.Join(amd, "mem_info_vram_used"): "4294967296\n",
		filepath.Join(intel, "vendor"):           "0x8086\n",
	} {
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, []byte(content), 0o600)
	}
	if got := readDRM([]string{amd, intel}); !reflect.DeepEqual(got, []GPUUsage{{37, true, 4 << 30}}) {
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
	n.runOnce = func(context.Context) (string, error) { once++; return "0, 5, 100\n", nil }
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
	_, _ = io.WriteString(fake.last(), "0, 80, 2048\n1, 20, 1024\n")
	waitFor(t, func() bool { got, ok := n.Read(ctx); return ok && len(got) == 2 })
	if got, _ := n.Read(ctx); got[0] != (GPUUsage{80, true, 2048 << 20}) || once != 1 {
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
	n.latest = map[int]reading{0: {GPUUsage{50, true, 1}, clock}}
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
	gpu := &fakeGPU{gpus: []GPUUsage{{10, true, 1}, {20, true, 2}}}
	rx, tx := uint64(0), uint64(0)
	clock := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	s := &Sampler{
		interval: DefaultInterval, change: make(chan struct{}, 1), now: func() time.Time { return clock },
		gpu: gpu, nics: func() (uint64, uint64, bool) { return rx, tx, true },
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
	if !reflect.DeepEqual(gpu.watched, []time.Duration{DefaultInterval, WatchInterval, DefaultInterval}) &&
		!reflect.DeepEqual(gpu.watched, []time.Duration{DefaultInterval, DefaultInterval}) {
		t.Fatalf("watch calls %v", gpu.watched)
	}
}
