package forward

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Stream limits. The relay multiplexes every requester's streams onto this machine's one session, so the
// caps are per session; a stream over a cap is closed without an answer.
const (
	// maxPreauthStreams bounds the streams that are still reading their header and proof or running the Noise
	// handshake. Each holds a slot for at most headerDeadline.
	maxPreauthStreams = 64
	// maxSessionStreams bounds the streams one relay session holds open at once, spliced ones included.
	maxSessionStreams = 1024
	// maxLocalForwards bounds the local connections that are being carried over FORWARD streams at once.
	maxLocalForwards = 512
)

// Refusal logs are driven by peers, so each message is logged at most refusalLogBurst times per
// refusalLogWindow; the next line after a quiet window says how many were dropped.
const (
	refusalLogBurst  = 10
	refusalLogWindow = time.Minute
)

type logLimiter struct {
	mu      sync.Mutex
	windows map[string]*logWindow
}

type logWindow struct {
	start   time.Time
	logged  int
	dropped int
}

// allow reports whether msg may be logged at now, and how many lines of msg were dropped before it.
func (l *logLimiter) allow(msg string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.windows == nil {
		l.windows = map[string]*logWindow{}
	}
	w := l.windows[msg]
	if w == nil || now.Sub(w.start) >= refusalLogWindow {
		dropped := 0
		if w != nil {
			dropped = w.dropped
		}
		l.windows[msg] = &logWindow{start: now, logged: 1}
		return true, dropped
	}
	if w.logged >= refusalLogBurst {
		w.dropped++
		return false, 0
	}
	w.logged++
	return true, 0
}

// refused logs a refusal a peer caused, rate limited per message. The messages are fixed strings, so the
// limiter holds one entry per call site.
func (m *Manager) refused(level slog.Level, msg string, args ...any) {
	ok, dropped := m.refusals.allow(msg, m.nowFunc())
	if !ok {
		return
	}
	if dropped > 0 {
		args = append(args, "suppressed", dropped)
	}
	m.cfg.Log.Log(context.Background(), level, msg, args...)
}
