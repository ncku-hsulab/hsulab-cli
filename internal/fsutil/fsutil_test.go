package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var errBusy = errors.New("busy")

func noSleep(t *testing.T) *time.Duration {
	t.Helper()
	var slept time.Duration
	old := sleep
	sleep = func(d time.Duration) { slept += d }
	t.Cleanup(func() { sleep = old })
	return &slept
}

func TestRetryWaitsOutTransientErrors(t *testing.T) {
	noSleep(t)
	calls := 0
	err := retry(func() error {
		calls++
		if calls < 4 {
			return errBusy
		}
		return nil
	}, func(err error) bool { return errors.Is(err, errBusy) })
	if err != nil || calls != 4 {
		t.Fatalf("err=%v calls=%d, want success on the 4th call", err, calls)
	}
}

func TestRetryStopsOnPermanentError(t *testing.T) {
	noSleep(t)
	calls := 0
	err := retry(func() error { calls++; return fs.ErrPermission }, func(err error) bool { return errors.Is(err, errBusy) })
	if !errors.Is(err, fs.ErrPermission) || calls != 1 {
		t.Fatalf("err=%v calls=%d, want one call", err, calls)
	}
}

func TestRetryGivesUp(t *testing.T) {
	slept := noSleep(t)
	err := retry(func() error { return errBusy }, func(error) bool { return true })
	if !errors.Is(err, errBusy) {
		t.Fatalf("err=%v", err)
	}
	if *slept < retryFor || *slept > retryFor+time.Second {
		t.Fatalf("waited %v, want about %v", *slept, retryFor)
	}
}

func TestWriteFileAtomicReplaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	for _, content := range []string{"one", "two"} {
		if err := WriteFileAtomic(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != content {
			t.Fatalf("read %q, %v; want %q", got, err, content)
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}

func TestRemoveMissingIsNotAnError(t *testing.T) {
	if err := Remove(filepath.Join(t.TempDir(), "absent")); err != nil {
		t.Fatal(err)
	}
}
