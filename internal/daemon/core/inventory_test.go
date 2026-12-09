package core

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/metrics"
)

// Every hardware fact reaches the Inventory message.
func TestInventoryMessage(t *testing.T) {
	msg := inventoryMessage(inventory.Inventory{
		Hash: "h", CPUVendor: "Intel", CPUModel: "Xeon", CPUCores: 64, CPUPhysicalCores: 32,
		CPUBaseHz: 2_100_000_000, CPUMaxHz: 4_100_000_000, MemoryTotal: 1 << 30, MemoryType: "DDR5",
		MemorySpeedMTs: 4800, SystemVendor: "Supermicro", SystemModel: "X13DEI",
		GPUs:       []inventory.GPU{{Name: "H100", Vendor: "NVIDIA", DriverVersion: "595.71.05", MemoryTotal: 80 << 30}},
		Drives:     []inventory.Drive{{Model: "990 PRO", SizeBytes: 2e12, Kind: "nvme"}},
		Interfaces: []inventory.Interface{{Name: "eno1", Kind: "ethernet", SpeedMbps: 10000}},
	})
	if msg.CpuVendor != "Intel" || msg.CpuPhysicalCores != 32 || msg.CpuBaseHz != 2_100_000_000 || msg.CpuMaxHz != 4_100_000_000 ||
		msg.MemoryType != "DDR5" || msg.MemorySpeedMts != 4800 || msg.SystemVendor != "Supermicro" || msg.SystemModel != "X13DEI" {
		t.Fatalf("scalars %+v", msg)
	}
	if g := msg.Gpus[0]; g.Vendor != "NVIDIA" || g.DriverVersion != "595.71.05" || g.MemoryTotalBytes != 80<<30 {
		t.Fatalf("gpu %+v", g)
	}
	if d := msg.Drives[0]; d.Model != "990 PRO" || d.Kind != "nvme" || msg.Interfaces[0].SpeedMbps != 10000 {
		t.Fatalf("drives %+v interfaces %+v", msg.Drives, msg.Interfaces)
	}
}

// Network throughput reaches the Metrics message (it never did before 2026-12-06).
func TestMetricsMessageNetwork(t *testing.T) {
	msg := metricsMessage(metrics.Sample{NetRxPerSec: 1500, NetTxPerSec: 250})
	if msg.NetworkRxBytesPerSec != 1500 || msg.NetworkTxBytesPerSec != 250 {
		t.Fatalf("network %v %v", msg.NetworkRxBytesPerSec, msg.NetworkTxBytesPerSec)
	}
}

// A GPU whose utilization is unknown (gpu-lab's vGPU) still reports its memory, with utilization
// unset rather than a false 0 %; the entries stay aligned with the inventory.
func TestMetricsMessageUnknownUtilization(t *testing.T) {
	msg := metricsMessage(metrics.Sample{GPUs: []metrics.GPUUsage{
		{Utilization: 30, UtilizationKnown: true, MemoryUsed: 1}, {MemoryUsed: 2}, {Utilization: 0, UtilizationKnown: true},
	}})
	if len(msg.Gpus) != 3 || msg.Gpus[0].GetUtilizationPercent() != 30 || msg.Gpus[1].UtilizationPercent != nil ||
		msg.Gpus[1].GetMemoryUsedBytes() != 2 || msg.Gpus[2].UtilizationPercent == nil {
		t.Fatalf("gpus %+v", msg.Gpus)
	}
}

// Load, swap, cache, per-interface rates and GPU temperature, power and clock reach the message;
// what the machine could not read stays unset (nil), never 0.
func TestMetricsMessageExtras(t *testing.T) {
	temp, clock, cache := 61.0, uint32(1785), uint64(3<<30)
	msg := metricsMessage(metrics.Sample{
		Load:        &metrics.LoadAverage{One: 1.5, Five: 2, Fifteen: 0},
		Swap:        &metrics.SwapUsage{Used: 0, Total: 0},
		MemoryCache: &cache,
		Interfaces:  []metrics.InterfaceRate{{Name: "eth0", RxPerSec: 10, TxPerSec: 2}},
		GPUs:        []metrics.GPUUsage{{MemoryUsed: 1, TemperatureC: &temp}, {MemoryUsed: 2, SMClockMHz: &clock}},
	})
	if msg.Load1 == nil || msg.GetLoad1() != 1.5 || msg.Load15 == nil || msg.GetLoad15() != 0 {
		t.Fatalf("load %v %v", msg.Load1, msg.Load15)
	}
	if msg.SwapTotalBytes == nil || msg.GetSwapTotalBytes() != 0 || msg.GetMemoryCacheBytes() != 3<<30 {
		t.Fatal("no swap is a known 0; cache sent")
	}
	if len(msg.Interfaces) != 1 || msg.Interfaces[0].GetName() != "eth0" || msg.Interfaces[0].GetRxBytesPerSec() != 10 {
		t.Fatalf("interfaces %+v", msg.Interfaces)
	}
	g0, g1 := msg.Gpus[0], msg.Gpus[1]
	if g0.GetTemperatureCelsius() != 61 || g0.SmClockMhz != nil || g0.PowerWatts != nil ||
		g1.TemperatureCelsius != nil || g1.GetSmClockMhz() != 1785 || g1.PowerLimitWatts != nil {
		t.Fatalf("gpus %+v", msg.Gpus)
	}

	empty := metricsMessage(metrics.Sample{})
	if empty.Load1 != nil || empty.SwapUsedBytes != nil || empty.MemoryCacheBytes != nil {
		t.Fatal("unknown stays unset")
	}
}

// A session sends the inventory at once, then again only when a re-check finds a new hash.
func TestReportInventoryOnChange(t *testing.T) {
	var mu sync.Mutex
	hash := "a"
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	d := New(Deps{
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Reports: signerFor(t, id),
		Inventory: func(context.Context) (inventory.Inventory, error) {
			mu.Lock()
			defer mu.Unlock()
			return inventory.Inventory{Hash: hash}, nil
		},
		InventoryRecheck: 10 * time.Millisecond,
	})
	sent := make(chan string, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.reportInventory(ctx, func(env *controlv1.Envelope) {
		if kind, raw, ok := reportFrame(env); ok && kind == "inventory" {
			var inv controlv1.Inventory
			if proto.Unmarshal(raw, &inv) == nil {
				sent <- inv.GetHash()
			}
		}
	})
	if got := <-sent; got != "a" {
		t.Fatalf("first %q", got)
	}
	time.Sleep(50 * time.Millisecond)
	select {
	case got := <-sent:
		t.Fatalf("unchanged inventory resent: %q", got)
	default:
	}
	mu.Lock()
	hash = "b"
	mu.Unlock()
	select {
	case got := <-sent:
		if got != "b" {
			t.Fatalf("changed %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("a changed inventory was not sent")
	}
}
