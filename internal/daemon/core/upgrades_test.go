package core

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// The path closes its upgrade channel when the session ends, while the daemon's context lives
// on: the logger stops there instead of reading the closed channel forever (it spun a core and
// wrote millions of empty "relay path upgraded" lines on gpu-lab, 2026-12-06).
func TestLogUpgradesStopsWhenThePathCloses(t *testing.T) {
	var buf bytes.Buffer
	d := New(Deps{Log: slog.New(slog.NewTextHandler(&buf, nil))})
	upgrades := make(chan transport.Kind, 1)
	upgrades <- transport.KindQUIC
	close(upgrades)
	done := make(chan struct{})
	go func() {
		d.logUpgrades(context.Background(), upgrades)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("logUpgrades kept running after the channel closed")
	}
	if n := strings.Count(buf.String(), "relay path upgraded"); n != 1 {
		t.Fatalf("logged %d upgrades, want the one sent", n)
	}
}
