package service

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Kind names what a ledger entry created.
type Kind string

const (
	KindFile      Kind = "file"         // a file or directory the daemon wrote
	KindService   Kind = "service"      // a service definition the manager loaded
	KindHostsRule Kind = "hosts-block"  // a managed hosts-file block (S6)
	KindSSHDrop   Kind = "sshd-drop-in" // sshd_config.d drop-in (S7)
	KindAccount   Kind = "account"      // a local account; never deleted without a signed instruction
)

// LedgerEntry is one thing the daemon created. Remove undoes entries of the reversible kinds.
type LedgerEntry struct {
	Kind Kind   `json:"kind"`
	Path string `json:"path,omitempty"`
	Name string `json:"name,omitempty"`
	// ForUserID, CreatedAt and Groups describe an account entry (the directory user it was created
	// for, the creation time and the groups it was added to). They are empty for other kinds.
	ForUserID string    `json:"forUserId,omitempty"`
	CreatedAt time.Time `json:"createdAt,omitzero"`
	Groups    []string  `json:"groups,omitempty"`
}

// Ledger is the persisted record of created entries.
type Ledger struct {
	path string
	mu   sync.Mutex
}

// NewLedger returns the ledger stored at path.
func NewLedger(path string) *Ledger { return &Ledger{path: path} }

// Add appends entries and persists the ledger.
func (l *Ledger) Add(entries ...LedgerEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	all, err := l.readLocked()
	if err != nil {
		return err
	}
	all = append(all, entries...)
	return l.writeLocked(all)
}

// Entries returns the recorded entries.
func (l *Ledger) Entries() ([]LedgerEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.readLocked()
}

// Drop removes one entry after it was undone.
func (l *Ledger) Drop(e LedgerEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	all, err := l.readLocked()
	if err != nil {
		return err
	}
	kept := all[:0]
	for _, x := range all {
		if x.Kind != e.Kind || x.Path != e.Path || x.Name != e.Name {
			kept = append(kept, x)
		}
	}
	return l.writeLocked(kept)
}

func (l *Ledger) readLocked() ([]LedgerEntry, error) {
	data, err := os.ReadFile(l.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []LedgerEntry
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (l *Ledger) writeLocked(entries []LedgerEntry) error {
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(l.path, data, 0o600)
}
