// Package forward is the client side and the target side of HsuLab Connect local forwards
// (design section 4.5, protocol section 8.7).
//
// Client side: every mounted (machine, service) gets a stable loopback address from 127.77.0.0/16,
// recorded in forwards.json. A listener on <address>:<remote port> carries each connection over a
// FORWARD stream to the machine, Noise IK encrypted. The hosts file gets one managed block that
// names the address, so `<service>.<machine>.hsulab.internal` resolves locally.
//
// Target side: FORWARD streams from the relay are answered by the Noise responder, checked
// against the verified policy (policystore.Authorize), and spliced to 127.0.0.1:<port>.
package forward

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Pool is the loopback range the client side allocates from (design section 4.5).
var Pool = netip.MustParsePrefix("127.77.0.0/16")

// firstIndex is the first allocated host index; 127.77.0.0 and 127.77.0.1 are not handed out.
const firstIndex = 2

// AnyPortService is the service key used for the owner's any-port access to a machine.
const AnyPortService = "*"

// stateVersion is the forwards.json format version.
const stateVersion = 1

// Entry is one persisted allocation.
type Entry struct {
	// Key is "<machineId>/<service>", or "<machineId>/*" for the owner's any-port access.
	Key  string `json:"key"`
	Addr string `json:"addr"`
	// AliasBoot identifies an alias created by this daemon during this boot.
	AliasBoot string `json:"aliasBoot,omitempty"`
}

// State is the content of forwards.json.
type State struct {
	Version int `json:"version"`
	// Entries are the stable address allocations. They are never reused for another key while the
	// file exists, so a service keeps its address across reboots and renames.
	Entries []Entry `json:"entries"`
	// Disabled lists the keys the person switched off (`hsulab connect service unmount`).
	Disabled []string `json:"disabled,omitempty"`
	// LocalPorts overrides the local listening port of a mount (`hsulab connect service mount <svc> --port <p>`).
	// The service's own port stays the target; only the port on 127.77.x.y changes. Used when a local
	// wildcard listener already holds the service port (PROTOCOL.md 12.1a, known limitation).
	LocalPorts map[string]int `json:"localPorts,omitempty"`
	// HostsEOLAdded records that the managed hosts block was appended after a line that had no
	// line ending, so removing the block can restore the file byte for byte.
	HostsEOLAdded bool `json:"hostsEolAdded,omitempty"`
	// TargetKeys pins each machine's Noise key by machine ID, on first use (trust on first use). A later key for the
	// same machine is refused until the person confirms it (`hsulab connect trust`). Values are base64url.
	TargetKeys map[string]string `json:"targetKeys,omitempty"`
}

// ErrPoolExhausted means every address in the pool is allocated.
var ErrPoolExhausted = errors.New("forward: no loopback address left in 127.77.0.0/16")

// StateStore loads and saves forwards.json. Methods are safe for concurrent use.
type StateStore struct {
	path string

	mu sync.Mutex
	st State
}

// OpenState loads path, or starts an empty state when the file does not exist.
func OpenState(path string) (*StateStore, error) {
	s := &StateStore{path: path, st: State{Version: stateVersion}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.st); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if s.st.Version != stateVersion {
		return nil, fmt.Errorf("%s has unsupported version %d", path, s.st.Version)
	}
	seen := map[string]bool{}
	for _, entry := range s.st.Entries {
		addr, err := netip.ParseAddr(entry.Addr)
		if err != nil || !Pool.Contains(addr) || addr.Less(indexAddr(firstIndex)) || seen[entry.Addr] {
			return nil, fmt.Errorf("invalid forward allocation in %s", path)
		}
		seen[entry.Addr] = true
	}
	return s, nil
}

// Snapshot returns a copy of the state.
func (s *StateStore) Snapshot() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneState(s.st)
}

// Update applies f and saves the result atomically (mode 0600).
func (s *StateStore) Update(f func(*State)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneState(s.st)
	f(&next)
	if reflect.DeepEqual(s.st, next) {
		return nil
	}
	if err := writeAtomic(s.path, next); err != nil {
		return err
	}
	s.st = next
	return nil
}

// Address returns the stable address for key, allocating and saving one when needed.
func (s *StateStore) Address(key string) (netip.Addr, error) {
	var out netip.Addr
	err := s.Update(func(st *State) {
		for _, e := range st.Entries {
			if e.Key == key {
				out = netip.MustParseAddr(e.Addr)
				return
			}
		}
		used := map[string]bool{}
		for _, e := range st.Entries {
			used[e.Addr] = true
		}
		out = netip.Addr{}
		for i := firstIndex; i < 1<<16; i++ {
			a := indexAddr(i)
			if !used[a.String()] {
				out = a
				break
			}
		}
		if out.IsValid() {
			st.Entries = append(st.Entries, Entry{Key: key, Addr: out.String()})
			sort.Slice(st.Entries, func(i, j int) bool { return st.Entries[i].Key < st.Entries[j].Key })
		}
	})
	if err != nil {
		return netip.Addr{}, err
	}
	if !out.IsValid() {
		return netip.Addr{}, ErrPoolExhausted
	}
	return out, nil
}

// indexAddr maps index i (0..65535) to 127.77.(i>>8).(i&255).
func indexAddr(i int) netip.Addr {
	base := Pool.Addr().As4()
	hi, lo := byte((i>>8)&0xff), byte(i&0xff)
	return netip.AddrFrom4([4]byte{base[0], base[1], hi, lo})
}

func cloneState(st State) State {
	out := State{Version: st.Version, HostsEOLAdded: st.HostsEOLAdded}
	out.Entries = append([]Entry(nil), st.Entries...)
	out.Disabled = append([]string(nil), st.Disabled...)
	if st.LocalPorts != nil {
		out.LocalPorts = make(map[string]int, len(st.LocalPorts))
		for k, v := range st.LocalPorts {
			out.LocalPorts[k] = v
		}
	}
	if st.TargetKeys != nil {
		out.TargetKeys = make(map[string]string, len(st.TargetKeys))
		for k, v := range st.TargetKeys {
			out.TargetKeys[k] = v
		}
	}
	return out
}

// PinnedTargetKey returns the Noise key pinned for machineID, if any.
func (s *StateStore) PinnedTargetKey(machineID string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	enc, ok := s.st.TargetKeys[machineID]
	if !ok {
		return nil, false
	}
	raw, err := policy.DecodeBase64URL(enc)
	if err != nil {
		return nil, false
	}
	return raw, true
}

// PinTargetKey pins key as machineID's Noise key and saves it.
func (s *StateStore) PinTargetKey(machineID string, key []byte) error {
	return s.Update(func(st *State) {
		if st.TargetKeys == nil {
			st.TargetKeys = map[string]string{}
		}
		st.TargetKeys[machineID] = policy.EncodeBase64URL(key)
	})
}

// writeAtomic writes v as JSON to path through a temporary file in the same directory.
func writeAtomic(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".forwards-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, path)
}
