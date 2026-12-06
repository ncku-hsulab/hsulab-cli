package core

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"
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

// A session sends the inventory at once, then again only when a re-check finds a new hash.
func TestReportInventoryOnChange(t *testing.T) {
	var mu sync.Mutex
	hash := "a"
	d := New(Deps{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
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
	go d.reportInventory(ctx, func(env *controlv1.Envelope) { sent <- env.GetInventory().GetHash() })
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
