//go:build connect2

package mesh

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
)

func TestMeshActivityRestart(t *testing.T) {
	dir := t.TempDir()
	dst := makeEndpoint(t, "dst", "10.77.1.1")
	source := func() authz.Target { return *dst.policy.Load() }
	open := func() *Activity {
		t.Helper()
		a, err := OpenActivity(dir, "dst", source)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := open()
	before := a.Target()
	now := time.Now().UTC().Truncate(time.Second)
	a.record("dst", "owner", now)
	if len(before.Activity) != 0 {
		t.Fatal("mutated an existing snapshot")
	}
	if _, err := os.Stat(a.path); !os.IsNotExist(err) {
		t.Fatal("packet processing wrote activity")
	}
	if err := a.Flush(); err != nil {
		t.Fatal(err)
	}
	first, err := os.Stat(a.path)
	if err != nil {
		t.Fatal(err)
	}
	a.record("dst", "owner", now)
	a.record("dst", "owner", now.Add(-time.Hour))
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := os.Stat(a.path)
	if err != nil || !os.SameFile(first, second) {
		t.Fatal("unchanged snapshot rewritten")
	}
	restarted := open()
	if !restarted.Target().Activity["owner"].Equal(now) {
		t.Fatal("missing restored activity")
	}
	other := makeEndpoint(t, "other", "10.77.1.2")
	isolated, err := OpenActivity(dir, "other", func() authz.Target { return *other.policy.Load() })
	if err != nil || len(isolated.Target().Activity) != 0 {
		t.Fatal("activity crossed machine boundary")
	}
	dst.policy.Store(other.policy.Load())
	if restarted.Target().Machine() != "" {
		t.Fatal("accepted a different machine after policy replacement")
	}
}

// An unreadable file, or a clock set back, must not keep the mesh from starting.
func TestMeshActivityDamaged(t *testing.T) {
	dir := t.TempDir()
	dst := makeEndpoint(t, "dst", "10.77.1.1")
	source := func() authz.Target { return *dst.policy.Load() }
	a, err := OpenActivity(dir, "dst", source)
	if err != nil {
		t.Fatal(err)
	}
	open := func(raw string) map[string]time.Time {
		t.Helper()
		if err := os.WriteFile(a.path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		next, err := OpenActivity(dir, "dst", source)
		if err != nil {
			t.Fatal(err)
		}
		return next.Target().Activity
	}
	for _, raw := range []string{"", "{", `{"machine":"other","lastUse":{"owner":"2026-01-01T00:00:00Z"}}`} {
		if got := open(raw); len(got) != 0 {
			t.Fatalf("%q kept %v", raw, got)
		}
	}
	if last := open(`{"machine":"dst","lastUse":{"owner":"9999-01-01T00:00:00Z"}}`)["owner"]; last.IsZero() || last.After(time.Now()) {
		t.Fatalf("a time ahead of the clock became %v", last)
	}
}

// Opening a file with a time ahead of the clock must not renew the grant every time.
func TestMeshActivityFutureTimeIsCorrectedOnce(t *testing.T) {
	dir := t.TempDir()
	dst := makeEndpoint(t, "dst", "10.77.1.1")
	source := func() authz.Target { return *dst.policy.Load() }
	a, err := OpenActivity(dir, "dst", source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.path, []byte(`{"machine":"dst","lastUse":{"owner":"9999-01-01T00:00:00Z"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := OpenActivity(dir, "dst", source)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(a.path)
	if err != nil || strings.Contains(string(raw), "9999") {
		t.Fatalf("the future time stayed on disk: %s, %v", raw, err)
	}
}

func TestMeshActivityCheckpointIsHourly(t *testing.T) {
	dst := makeEndpoint(t, "dst", "10.77.1.1")
	a, err := OpenActivity(t.TempDir(), "dst", func() authz.Target { return *dst.policy.Load() })
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	writes := 0
	var last os.FileInfo
	for minute := range 61 {
		a.record("dst", "owner", start.Add(time.Duration(minute)*time.Minute))
		if err := a.Checkpoint(); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(a.path)
		if err != nil {
			t.Fatal(err)
		}
		if last == nil || !os.SameFile(last, info) {
			writes++
		}
		last = info
	}
	if writes != 2 {
		t.Fatalf("an hour of steady use wrote %d times, want 2", writes)
	}
}
