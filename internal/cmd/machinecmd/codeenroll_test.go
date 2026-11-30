package machinecmd

import (
	"context"
	"testing"
	"time"
)

func TestWaitDaemonReadyWaitsForTheSocket(t *testing.T) {
	calls := 0
	ready := func(context.Context) bool { calls++; return calls >= 3 }
	if !waitDaemonReady(context.Background(), ready, 10, time.Millisecond) || calls != 3 {
		t.Fatalf("calls %d: a daemon that comes up on the third poll must be waited for", calls)
	}
}

func TestWaitDaemonReadyGivesUp(t *testing.T) {
	calls := 0
	ready := func(context.Context) bool { calls++; return false }
	if waitDaemonReady(context.Background(), ready, 4, time.Millisecond) || calls != 4 {
		t.Fatalf("calls %d: a daemon that never answers must fail after the tries", calls)
	}
}
