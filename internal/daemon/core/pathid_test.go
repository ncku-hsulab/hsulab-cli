package core

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/metrics"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// Every connection has its own pathId, so the relay replaces a carrier that a network change left behind.
func TestReconnectUsesNewPathID(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy.json"), "", "", nil, policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := OpenSettings(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := settings.Update(func(s *Settings) { s.MachineID = "11111111-2222-4333-8444-555555555555" }); err != nil {
		t.Fatal(err)
	}
	d := New(Deps{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Identity: id, Settings: settings, Version: "test",
		Dialer: &fakeDialer{sessions: make(chan *fakeSession, 4)}, Policy: store, Sampler: metrics.NewSampler(),
		Backoff: func(int) time.Duration { return time.Millisecond }, PingInterval: time.Hour,
	})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	next := func() (net.Conn, []byte) {
		t.Helper()
		relay := <-relayConns
		_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
		env, err := ReadFrame(relay)
		if err != nil {
			t.Fatal(err)
		}
		return relay, env.GetHello().GetPathId()
	}
	first, a := next()
	_ = first.Close()
	second, b := next()
	if len(a) != 16 || len(b) != 16 || bytes.Equal(a, b) {
		t.Fatalf("path ids %x and %x, want two different 16-byte values", a, b)
	}
	cancel()
	_ = second.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
