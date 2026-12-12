//go:build connect2

package mesh

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"

	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
)

type activitySnapshot struct {
	Machine string               `json:"machine"`
	LastUse map[string]time.Time `json:"lastUse"`
}

// Activity belongs to one receiving machine. Snapshots are immutable, including
// while Flush writes them, so packet processing never waits for filesystem I/O.
type Activity struct {
	source  func() authz.Target
	path    string
	mu      sync.Mutex
	current *activitySnapshot
	closed  bool

	flushMu sync.Mutex
	saved   *activitySnapshot
}

// OpenActivity restores local grant activity from a private daemon directory.
// Use a single writer per machine. An empty directory argument disables storage.
func OpenActivity(dir, machine string, source func() authz.Target) (*Activity, error) {
	if machine == "" || source == nil || source().Machine() != machine {
		return nil, errors.New("invalid activity target")
	}
	state := &activitySnapshot{Machine: machine, LastUse: make(map[string]time.Time)}
	a := &Activity{source: source, current: state, saved: state}
	if dir == "" {
		return a, nil
	}
	a.path = filepath.Join(dir, fmt.Sprintf("activity-%x.json", sha256.Sum256([]byte(machine))))
	raw, err := os.ReadFile(a.path)
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	var restored activitySnapshot
	if err := json.Unmarshal(raw, &restored); err != nil || restored.Machine != machine || restored.LastUse == nil {
		return nil, errors.New("invalid mesh activity snapshot")
	}
	now := time.Now()
	for grant, last := range restored.LastUse {
		if grant == "" || last.IsZero() || last.After(now) {
			return nil, errors.New("invalid mesh activity timestamp")
		}
	}
	a.current, a.saved = &restored, &restored
	return a, nil
}

// Target preserves the source's latest reductions and LastUse. The protocol
// evaluates the newer of LastUse and Activity without touching either map.
func (a *Activity) Target() authz.Target {
	p := a.source()
	a.mu.Lock()
	state, closed := a.current, a.closed
	a.mu.Unlock()
	if closed || p.Machine() != state.Machine {
		return authz.Target{}
	}
	if len(p.Activity) == 0 {
		p.Activity = state.LastUse
	} else {
		p.Activity = maps.Clone(p.Activity)
		for id, last := range state.LastUse {
			if last.After(p.Activity[id]) {
				p.Activity[id] = last
			}
		}
	}
	return p
}

// Record the authorization instant, not the completion time of a blocked write.
func (a *Activity) record(machine, id string, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.current
	if a.closed || s.Machine != machine || id == "" || now.Unix() <= s.LastUse[id].Unix() {
		return
	}
	next := maps.Clone(s.LastUse)
	next[id] = now.UTC().Truncate(time.Second)
	a.current = &activitySnapshot{Machine: machine, LastUse: next}
}

// Flush checkpoints changes since the last successful write. Call periodically
// outside the packet path. A crash loses at most the unflushed activity.
func (a *Activity) Flush() error {
	a.flushMu.Lock()
	defer a.flushMu.Unlock()
	a.mu.Lock()
	s := a.current
	a.mu.Unlock()
	if a.path == "" || s == a.saved {
		return nil
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(a.path), 0o700); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(a.path, raw, 0o600); err != nil {
		return err
	}
	a.saved = s
	return nil
}

// Close stops accepting activity and flushes once the node has stopped.
// A failed final write can be retried with Flush or Close.
func (a *Activity) Close() error {
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
	return a.Flush()
}
