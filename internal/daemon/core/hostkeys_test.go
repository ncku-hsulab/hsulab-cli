package core

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// The host keys are reported when sshd creates them after the session started, once per change.
func TestHostKeysReportedWhenSSHDTurnsOn(t *testing.T) {
	old := hostKeysCheckInterval
	hostKeysCheckInterval = 5 * time.Millisecond
	defer func() { hostKeysCheckInterval = old }()

	var mu sync.Mutex
	keys := ""
	reads := 0
	d := &Daemon{deps: Deps{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HostKeys: func(context.Context) (*controlv1.HostKeys, error) {
			mu.Lock()
			defer mu.Unlock()
			reads++
			if keys == "" {
				return nil, errors.New("no_host_keys")
			}
			return &controlv1.HostKeys{Keys: []*controlv1.HostKeys_HostKey{{Algorithm: "ssh-ed25519", PublicKey: keys}}}, nil
		},
	}}
	sent := make(chan *controlv1.HostKeys, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.hostKeysWatch(ctx, func(e *controlv1.Envelope) { sent <- e.GetHostKeys() })

	waitReads := func(n int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			mu.Lock()
			r := reads
			mu.Unlock()
			if r >= n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("host keys read %d times, want %d", r, n)
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitReads(3)
	select {
	case <-sent:
		t.Fatal("a report was sent without host keys")
	default:
	}

	mu.Lock()
	keys = "ssh-ed25519 AAAA1"
	mu.Unlock()
	select {
	case hk := <-sent:
		if hk.GetKeys()[0].GetPublicKey() != "ssh-ed25519 AAAA1" {
			t.Fatalf("report = %v", hk)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no report after sshd created its keys")
	}
	mu.Lock()
	r := reads
	mu.Unlock()
	waitReads(r + 3)
	select {
	case <-sent:
		t.Fatal("unchanged keys were reported again")
	default:
	}

	mu.Lock()
	keys = "ssh-ed25519 AAAA2"
	mu.Unlock()
	select {
	case <-sent:
	case <-time.After(2 * time.Second):
		t.Fatal("changed keys were not reported")
	}
}
