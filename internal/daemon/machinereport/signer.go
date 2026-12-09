// Package machinereport numbers and signs the reports hsulabd sends about its machine. Each report is a
// hsulab.machine-report/1 document signed by the machine key and sent as Envelope.machine_report, whose bytes
// are the canonical JSON of the signed envelope (protocol v0.11.3). Its body is
// {"protobuf": base64 of the legacy control message of the kind}; Connect decodes that message and verifies the
// signature against the machine key it pinned, then accepts the report only above the machine's last sequence.
package machinereport

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

// blockSize is how many sequence numbers are reserved in the state file at a time. Numbers are stored before any
// report uses them, so a restart continues above the reserved block: a few numbers may be skipped, none reused.
const blockSize = 64

// Signer signs reports with the machine key and numbers them strictly increasing per machine across restarts.
type Signer struct {
	mu        sync.Mutex
	machineID string
	key       policy.PinnedKey
	priv      ed25519.PrivateKey
	path      string
	last      uint64 // highest number used
	reserved  uint64 // highest number stored in the state file
	now       func() time.Time
}

// stateFile is the persisted reservation: the highest sequence number that may have been used.
type stateFile struct {
	Reserved uint64 `json:"reserved"`
}

// Open returns a signer for machineID that continues the sequence stored at path (root-only). A missing or
// unreadable file starts the sequence at the current time in milliseconds, so a lost state never reuses old numbers
// and Connect does not refuse the reports. An empty path keeps the sequence in memory (tests). now is the clock.
func Open(path, machineID string, id *keys.Identity, now func() time.Time) (*Signer, error) {
	if id == nil {
		return nil, errors.New("machine report: no machine key")
	}
	key, err := id.PinnedKey()
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	s := &Signer{machineID: machineID, key: key, priv: id.Ed25519Private, path: path, now: now}
	s.last = uint64(now().UnixMilli())
	if path != "" {
		data, err := os.ReadFile(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return nil, fmt.Errorf("machine report sequence: %w", err)
		default:
			var f stateFile
			if json.Unmarshal(data, &f) == nil && f.Reserved > 0 {
				s.last = f.Reserved
			}
		}
	}
	s.reserved = s.last
	return s, nil
}

// Send signs one report of kind carrying msg, the legacy control message of that kind, and hands the envelope to
// deliver. The sequence lock is held while deliver runs, so reports reach the stream in the order they were numbered.
func (s *Signer) Send(deliver func(*controlv1.Envelope), kind string, msg proto.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	env, err := s.signLocked(kind, msg)
	if err != nil {
		return err
	}
	deliver(env)
	return nil
}

// Last returns the highest sequence number used.
func (s *Signer) Last() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func (s *Signer) signLocked(kind string, msg proto.Message) (*controlv1.Envelope, error) {
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]string{"protobuf": base64.StdEncoding.EncodeToString(raw)})
	if err != nil {
		return nil, err
	}
	seq := s.last + 1
	if seq > s.reserved {
		if err := s.reserve(seq + blockSize - 1); err != nil {
			return nil, err
		}
		s.reserved = seq + blockSize - 1
	}
	env, err := policy.SignMachineReport(policy.MachineReport{
		MachineID: s.machineID, Kind: kind, Seq: seq, IssuedAt: policy.NewTimestamp(s.now()), Body: body,
	}, s.key, s.priv)
	if err != nil {
		return nil, err
	}
	canonical, err := env.Canonical()
	if err != nil {
		return nil, err
	}
	s.last = seq
	return &controlv1.Envelope{Body: &controlv1.Envelope_MachineReport{MachineReport: canonical}}, nil
}

// reserve stores upto as the highest sequence number that may be used, durably, before any number up to it is used.
func (s *Signer) reserve(upto uint64) error {
	if s.path == "" {
		return nil
	}
	data, err := json.Marshal(stateFile{Reserved: upto})
	if err != nil {
		return err
	}
	return writeSyncedAtomic(s.path, data)
}

// writeSyncedAtomic replaces path with data through a synced temporary file in the same directory, as a root-only
// file. A crash leaves the old or the new reservation, never a partial file.
func writeSyncedAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".machine-report-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
