// Package logging builds the structured logger every hsulab background process uses (hsulabd and the `hsulab service`
// agents). One level setting applies to all of them and defaults to warn, so routine events (sessions, path
// changes, update checks) are not written unless an operator asks for them. Repeated identical warnings and errors are
// written once per window with a count of the repeats, so a retry loop cannot flood the log.
package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// DefaultLevel is the level when none is configured: warnings and errors only.
const DefaultLevel = slog.LevelWarn

// RepeatWindow is how long an identical warning or error is held back after it was written. Within the window
// repeats are counted, not written; the next one after the window reports how many were held back.
const RepeatWindow = time.Hour

// maxTracked bounds the repeat table; a process that produces more distinct messages than this starts over.
const maxTracked = 512

// ParseLevel reads a level name: debug, info, warn, error. The empty string is the default.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return DefaultLevel, nil
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return 0, fmt.Errorf("unknown log level %q (use debug, info, warn or error)", s)
}

// New returns a text logger on w that writes records at level or above, with repeat suppression for warnings and
// errors.
func New(w io.Writer, level slog.Level) *slog.Logger {
	inner := slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})
	return slog.New(&handler{inner: inner, level: level, seen: &repeats{entries: map[string]*repeat{}}})
}

type repeat struct {
	last       time.Time
	suppressed int
}

// repeats is shared by every handler derived from one root handler, so WithAttrs keeps one table.
type repeats struct {
	mu      sync.Mutex
	entries map[string]*repeat
}

type handler struct {
	inner slog.Handler
	level slog.Level
	seen  *repeats
	pre   []slog.Attr
}

func (h *handler) Enabled(_ context.Context, level slog.Level) bool { return level >= h.level }

func (h *handler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level < slog.LevelWarn {
		return h.inner.Handle(ctx, r)
	}
	key := r.Level.String() + "|" + r.Message + "|" + attrsKey(h.pre, r)
	emit, held := h.seen.admit(key, time.Now())
	if !emit {
		return nil
	}
	if held > 0 {
		r.AddAttrs(slog.Int("repeatedSuppressed", held))
	}
	return h.inner.Handle(ctx, r)
}

// admit reports whether a record with key is written now, and how many identical records were held back since the
// last one written.
func (s *repeats) admit(key string, now time.Time) (bool, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key]
	if !ok {
		if len(s.entries) >= maxTracked {
			s.entries = map[string]*repeat{}
		}
		s.entries[key] = &repeat{last: now}
		return true, 0
	}
	if now.Sub(e.last) < RepeatWindow {
		e.suppressed++
		return false, 0
	}
	held := e.suppressed
	e.last, e.suppressed = now, 0
	return true, held
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &handler{inner: h.inner.WithAttrs(attrs), level: h.level, seen: h.seen, pre: append(append([]slog.Attr{}, h.pre...), attrs...)}
}

func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{inner: h.inner.WithGroup(name), level: h.level, seen: h.seen, pre: h.pre}
}

func attrsKey(pre []slog.Attr, r slog.Record) string {
	var b strings.Builder
	for _, a := range pre {
		fmt.Fprintf(&b, "%s=%v;", a.Key, a.Value.Any())
	}
	r.Attrs(func(a slog.Attr) bool {
		fmt.Fprintf(&b, "%s=%v;", a.Key, a.Value.Any())
		return true
	})
	return b.String()
}

// EnvLevel is the environment variable that sets a process's level where there is no settings file (the per-user
// `hsulab service` agents).
const EnvLevel = "HSULAB_LOG_LEVEL"
