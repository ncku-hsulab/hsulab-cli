package sshcmd

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// HostSuffix is the DNS suffix of HsuLab machines. A machine's SSH host is <machine>.ssh.hsulab.internal.
const HostSuffix = ".ssh.hsulab.internal"

// MachineName returns the machine name in an SSH host name.
func MachineName(host string) (string, bool) {
	name, ok := strings.CutSuffix(host, HostSuffix)
	if !ok || name == "" || strings.Contains(name, ".") {
		return "", false
	}
	return name, true
}

// VerifyHostKeys checks a signed host-keys document (hsulab.host-keys/1) against the machine key.
// The key must be the one the owner's genesis policy pins (its key ID is genesisKeyID), and the
// signature must verify. A bad signature, another machine's document or another key is refused.
func VerifyHostKeys(doc []byte, machineID string, machineKey ed25519.PublicKey, genesisKeyID string) ([]policy.HostKeyEntry, error) {
	if len(machineKey) != ed25519.PublicKeySize {
		return nil, errors.New("machine_key_unknown")
	}
	if policy.KeyIDFor(machineKey) != genesisKeyID {
		return nil, errors.New("machine_key_mismatch")
	}
	pinned, err := policy.NewEd25519Key(machineKey)
	if err != nil {
		return nil, err
	}
	env, err := policy.DecodeEnvelope(doc)
	if err != nil {
		return nil, fmt.Errorf("host keys: %w", err)
	}
	hk, err := policy.AcceptHostKeys(env, pinned, policy.Verifier{})
	if err != nil {
		return nil, fmt.Errorf("host keys: %w", err)
	}
	if hk.MachineID != machineID {
		return nil, errors.New("host_keys_machine_mismatch")
	}
	if len(hk.HostKeys) == 0 {
		return nil, errors.New("host_keys_empty")
	}
	return hk.HostKeys, nil
}

// RenderKnownHosts returns known_hosts with the lines for host replaced by keys. Lines of other
// hosts are kept as they are. Each key is one line, "<host> <algorithm> <base64>".
func RenderKnownHosts(existing []byte, host string, keys []policy.HostKeyEntry) []byte {
	var out bytes.Buffer
	for _, line := range strings.Split(strings.TrimRight(string(existing), "\n"), "\n") {
		if line == "" {
			continue
		}
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] == host {
			continue
		}
		out.WriteString(line + "\n")
	}
	for _, k := range keys {
		out.WriteString(host + " " + k.PublicKey + "\n")
	}
	return out.Bytes()
}

// WriteFileAtomic writes data to path with mode 0600 through a temporary file and a rename.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".hsulab-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
