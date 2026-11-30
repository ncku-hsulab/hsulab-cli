package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"sync"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Settings are the daemon's own choices, kept next to the key and policy. They are set at
// enrollment and by the owner's commands; nothing in them grants access.
type Settings struct {
	MachineID   string `json:"machineId"`
	MachineName string `json:"machineName"`
	// OwnerAccount is the OS account allowed to use the local API (Windows: OwnerSID).
	OwnerAccount string `json:"ownerAccount"`
	OwnerUID     int    `json:"ownerUid"`
	OwnerSID     string `json:"ownerSid,omitempty"`
	// OwnerUserID is the Portal user ID of the owner, taken from the genesis signer chain (the
	// first pinned signer). It is the requester identity of this machine's owner (Self.UserID).
	OwnerUserID string `json:"ownerUserId,omitempty"`
	// MachineProof is the MACHINE device-link chain this daemon presents when it originates forwards.
	// Genesis verifies it before it is stored.
	MachineProof []policy.Envelope `json:"machineProof,omitempty"`
	// PortalOrigin is the Portal this daemon trusts (its WebAuthn RP ID is the host). Empty means production.
	PortalOrigin string `json:"portalOrigin,omitempty"`
	// AutoUpdate is the per-machine opt-out (rev. 4): true by default.
	AutoUpdate bool `json:"autoUpdate"`
	// Relay is the relay target; empty fields use the defaults from pkg/transport.
	Relay RelaySettings `json:"relay"`
	// FirstSeen records when each release tag was first seen (automatic updates, 24 h rule).
	FirstSeen map[string]string `json:"firstSeen,omitempty"`
}

// RelaySettings names the relay endpoints. They come from the installer, not from the network.
type RelaySettings struct {
	Host     string `json:"host"`
	QUICAddr string `json:"quicAddr"`
	TCPAddr  string `json:"tcpAddr"`
	WSURL    string `json:"wsUrl"`
}

// DefaultRelay is the production relay (design section 4.4).
var DefaultRelay = RelaySettings{
	Host:     "relay.hsulab.net",
	QUICAddr: "relay.hsulab.net:443",
	TCPAddr:  "relay.hsulab.net:443",
	WSURL:    "wss://relay.hsulab.net/v1/ws",
}

// SettingsStore holds the settings and writes changes atomically. Enrollment changes the machine
// ID while the daemon runs, so every reader asks the store instead of keeping a copy.
type SettingsStore struct {
	path string
	mu   sync.Mutex
	s    Settings
}

// OpenSettings loads path. A missing file yields defaults (auto-update on, default relay): the
// installer creates the file with the owner before any enrollment happens.
func OpenSettings(path string) (*SettingsStore, error) {
	st := &SettingsStore{path: path, s: Settings{AutoUpdate: true, Relay: DefaultRelay}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &st.s); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if st.s.Relay.Host == "" {
		st.s.Relay = DefaultRelay
	}
	return st, nil
}

// Get returns a copy of the settings.
func (st *SettingsStore) Get() Settings {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := st.s
	out.FirstSeen = maps.Clone(st.s.FirstSeen)
	return out
}

// Update applies f and saves the result atomically with mode 0600.
func (st *SettingsStore) Update(f func(*Settings)) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	next := st.s
	next.FirstSeen = maps.Clone(st.s.FirstSeen)
	f(&next)
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(st.path), 0o700); err != nil {
		return err
	}
	tmp := st.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, st.path); err != nil {
		return err
	}
	st.s = next
	return nil
}
