package logging

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestDefaultLevelWritesWarningsOnly(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, DefaultLevel)
	log.Info("relay path upgraded")
	log.Debug("noisy detail")
	log.Warn("ssh certificate mode not applied")
	if strings.Contains(buf.String(), "relay path") || strings.Contains(buf.String(), "noisy") {
		t.Fatalf("routine events written at the default level: %q", buf.String())
	}
	if !strings.Contains(buf.String(), "ssh certificate mode") {
		t.Fatalf("warning missing: %q", buf.String())
	}
}

func TestRepeatedIdenticalWarningIsWrittenOnceAndCounted(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, DefaultLevel)
	for range 1000 {
		log.Warn("sshd_config_invalid", "machine", "gpu-lab")
	}
	if n := strings.Count(buf.String(), "sshd_config_invalid"); n != 1 {
		t.Fatalf("written %d times, want 1", n)
	}
	// The next one after the window reports how many were held back.
	h := log.Handler().(*handler)
	h.seen.mu.Lock()
	for _, e := range h.seen.entries {
		e.last = time.Now().Add(-2 * RepeatWindow)
	}
	h.seen.mu.Unlock()
	log.Warn("sshd_config_invalid", "machine", "gpu-lab")
	if !strings.Contains(buf.String(), "repeatedSuppressed=999") {
		t.Fatalf("held-back count not reported: %q", buf.String())
	}
}

func TestDifferentWarningsAreNotCollapsed(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, DefaultLevel)
	log.Warn("first", "error", "a")
	log.Warn("first", "error", "b")
	if strings.Count(buf.String(), "first") != 2 {
		t.Fatalf("distinct records collapsed: %q", buf.String())
	}
}

func TestParseLevel(t *testing.T) {
	for in, want := range map[string]slog.Level{"": slog.LevelWarn, "DEBUG": slog.LevelDebug, "Info": slog.LevelInfo, "warning": slog.LevelWarn, "error": slog.LevelError} {
		got, err := ParseLevel(in)
		if err != nil || got != want {
			t.Errorf("ParseLevel(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := ParseLevel("verbose"); err == nil {
		t.Fatal("unknown level accepted")
	}
}
