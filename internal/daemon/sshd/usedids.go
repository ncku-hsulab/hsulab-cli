package sshd

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// idStore keeps single-use IDs (removalId, confirmationId) until the document that carries them
// can no longer be accepted. It also keeps the stored result of each ID that has run, so a replay
// gets the same answer back instead of running again (PROTOCOL 12.1a, I4). Path persists both
// across restarts; empty keeps them in memory.
type idStore struct {
	Path string

	mu      sync.Mutex
	loaded  bool
	m       map[string]time.Time // ID -> expiry
	results map[string]IDResult  // ID -> result of a run that finished
}

// IDResult is the stored outcome of a single-use ID that ran: OK, or the stable code it failed with.
type IDResult struct {
	OK   bool   `json:"ok"`
	Code string `json:"code,omitempty"`
}

type idFile struct {
	Used    map[string]time.Time `json:"used"`
	Results map[string]IDResult  `json:"results,omitempty"`
}

// claim records id until expiry and reports true. It reports false when id is already recorded.
// The set is saved before claim returns, so a restart cannot reopen the ID.
func (s *idStore) claim(id string, expiry, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return false, err
	}
	for k, exp := range s.m {
		if now.After(exp) {
			delete(s.m, k)
			delete(s.results, k)
		}
	}
	if _, dup := s.m[id]; dup {
		return false, nil
	}
	s.m[id] = expiry
	if err := s.saveLocked(); err != nil {
		delete(s.m, id)
		return false, err
	}
	return true, nil
}

// result returns the stored outcome of id, if its run finished.
func (s *idStore) result(id string) (IDResult, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return IDResult{}, false, err
	}
	res, ok := s.results[id]
	return res, ok, nil
}

// finish stores the outcome of a claimed id. It is saved before the result is sent, so a replay after
// a crash still gets the same answer.
func (s *idStore) finish(id string, res IDResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadLocked(); err != nil {
		return err
	}
	if s.results == nil {
		s.results = map[string]IDResult{}
	}
	s.results[id] = res
	if err := s.saveLocked(); err != nil {
		delete(s.results, id)
		return err
	}
	return nil
}

func (s *idStore) loadLocked() error {
	if s.loaded {
		return nil
	}
	s.m = map[string]time.Time{}
	s.results = map[string]IDResult{}
	s.loaded = true
	if s.Path == "" {
		return nil
	}
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var f idFile
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	for id, exp := range f.Used {
		s.m[id] = exp
	}
	for id, res := range f.Results {
		s.results[id] = res
	}
	return nil
}

func (s *idStore) saveLocked() error {
	if s.Path == "" {
		return nil
	}
	data, err := json.MarshalIndent(idFile{Used: s.m, Results: s.results}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}
