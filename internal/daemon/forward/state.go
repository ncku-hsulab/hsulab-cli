// Package forward is the client side and the target side of HsuLab Connect local forwards
// (design section 4.5, protocol section 8.7, the M-1 step of the mesh spec section 13a).
//
// Client side: every machine the person can reach gets one stable loopback address from 127.77.0.0/16,
// recorded in forwards.json and named <machine>.hsulab.internal in the hosts file. The declared services
// the person mounts listen on <machine address>:<service port>, and each connection is carried over a
// FORWARD stream to the machine, Noise IK encrypted.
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
	"sort"
	"strings"
	"sync"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Pool is the loopback range the client side allocates from (design section 4.5).
var Pool = netip.MustParsePrefix("127.77.0.0/16")

// firstIndex is the first allocated host index; 127.77.0.0 and 127.77.0.1 are not handed out.
const firstIndex = 2

// stateVersion is the forwards.json format version. Version 2 allocates one address per machine.
const stateVersion = 2

// Entry is one persisted machine address.
type Entry struct {
	MachineID string `json:"machineId"`
	Addr      string `json:"addr"`
}

// State is the content of forwards.json.
type State struct {
	Version int `json:"version"`
	// Machines are the stable address allocations, one per machine. They are never reused for another machine while
	// the file exists, so a machine keeps its address across reboots and renames.
	Machines []Entry `json:"machines"`
	// Disabled lists the service mounts the person switched off, as "<machineId>/<service>"
	// (`hsulab connect service unmount`).
	Disabled []string `json:"disabled,omitempty"`
	// HostsEOLAdded records that the managed hosts block was appended after a line that had no
	// line ending, so removing the block can restore the file byte for byte.
	HostsEOLAdded bool `json:"hostsEolAdded,omitempty"`
	// TargetKeys pins each machine's Noise key by machine ID, on first use (trust on first use). A later key for the
	// same machine is refused until the person confirms it (`hsulab connect trust`). Values are base64url.
	TargetKeys map[string]string `json:"targetKeys,omitempty"`
	// Requested are the machines an owner named with `hsulab connect port` that the access view does not list (this
	// computer included), by machine ID. They get an address and a hosts name until the owner releases their last port.
	// The access view's name wins over a requested one.
	Requested map[string]string `json:"requested,omitempty"`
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
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	switch st.Version {
	case stateVersion:
	case 1:
		// Version 1 allocated one address per service and kept local port overrides. Those addresses are not
		// reused: machines get new ones. The trust pins and the hosts bookkeeping carry over, so a machine's
		// key stays pinned, and the service switches carry over too.
		st = carryOver(st)
	default:
		return nil, fmt.Errorf("%s has unsupported version %d", path, st.Version)
	}
	s.st = st
	return s, nil
}

// carryOver keeps what a version 1 file means in version 2: trust pins, hosts bookkeeping and the service switches.
// Version 1 any-port switches ("<machineId>/*") no longer exist and are dropped.
func carryOver(old State) State {
	next := State{Version: stateVersion, HostsEOLAdded: old.HostsEOLAdded, TargetKeys: old.TargetKeys}
	for _, key := range old.Disabled {
		if !strings.HasSuffix(key, "/*") {
			next.Disabled = append(next.Disabled, key)
		}
	}
	return next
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
	if err := writeAtomic(s.path, next); err != nil {
		return err
	}
	s.st = next
	return nil
}

// MachineAddress returns the stable address of a machine, allocating and saving one on first use.
func (s *StateStore) MachineAddress(machineID string) (netip.Addr, error) {
	// An existing allocation is read without writing: every reconcile asks for every machine's address.
	for _, e := range s.Snapshot().Machines {
		if e.MachineID == machineID {
			return netip.MustParseAddr(e.Addr), nil
		}
	}
	var out netip.Addr
	err := s.Update(func(st *State) {
		for _, e := range st.Machines {
			if e.MachineID == machineID {
				out = netip.MustParseAddr(e.Addr)
				return
			}
		}
		used := map[string]bool{}
		for _, e := range st.Machines {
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
			st.Machines = append(st.Machines, Entry{MachineID: machineID, Addr: out.String()})
			sort.Slice(st.Machines, func(i, j int) bool { return st.Machines[i].MachineID < st.Machines[j].MachineID })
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
	out.Machines = append([]Entry(nil), st.Machines...)
	out.Disabled = append([]string(nil), st.Disabled...)
	if st.Requested != nil {
		out.Requested = make(map[string]string, len(st.Requested))
		for k, v := range st.Requested {
			out.Requested[k] = v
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
