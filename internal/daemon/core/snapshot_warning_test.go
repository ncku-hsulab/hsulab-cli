package core

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// fakeSnapshots reports whether a snapshot has been accepted, and whether the wait is the one asked for.
type fakeSnapshots struct {
	at time.Time
	ok bool
}

func (f fakeSnapshots) LastRefresh() (time.Time, bool) { return f.at, f.ok }

// fakeWait stands in for the clock: it records the window and returns without sleeping, reporting ctxOK.
type fakeWait struct {
	asked []time.Duration
	ctxOK bool
}

func (f *fakeWait) wait(_ context.Context, d time.Duration) bool {
	f.asked = append(f.asked, d)
	return f.ctxOK
}

func warnLog(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// The start check waits exactly FirstSnapshotWindow (10 minutes) and warns at WARN when no snapshot has arrived.
func TestWarnNoSnapshotLogsWhenNoSnapshotArrives(t *testing.T) {
	var buf bytes.Buffer
	clock := &fakeWait{ctxOK: true}
	WarnNoSnapshot(context.Background(), fakeSnapshots{}, warnLog(&buf), FirstSnapshotWindow, clock.wait)

	if len(clock.asked) != 1 || clock.asked[0] != 10*time.Minute {
		t.Fatalf("waited %v, want one wait of 10m", clock.asked)
	}
	out := buf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "no directory snapshot received since start") {
		t.Fatalf("no start warning logged:\n%s", out)
	}
}

// A snapshot accepted inside the window silences the warning.
func TestWarnNoSnapshotSilentWhenSnapshotArrived(t *testing.T) {
	var buf bytes.Buffer
	clock := &fakeWait{ctxOK: true}
	WarnNoSnapshot(context.Background(), fakeSnapshots{at: time.Now(), ok: true}, warnLog(&buf), FirstSnapshotWindow, clock.wait)
	if buf.Len() != 0 {
		t.Fatalf("warned although a snapshot arrived:\n%s", buf.String())
	}
}

// A daemon stopped before the window ends never warns.
func TestWarnNoSnapshotSilentWhenStoppedFirst(t *testing.T) {
	var buf bytes.Buffer
	clock := &fakeWait{ctxOK: false}
	WarnNoSnapshot(context.Background(), fakeSnapshots{}, warnLog(&buf), FirstSnapshotWindow, clock.wait)
	if buf.Len() != 0 {
		t.Fatalf("warned after the daemon stopped:\n%s", buf.String())
	}
}
