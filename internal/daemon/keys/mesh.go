//go:build connect2

package keys

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// MeshKeys is shared by every connection and address family of one daemon.
// Only the enrolled Ed25519 identity survives restart. Never reuse the legacy
// Noise private key or require a new human signature to rotate a transport key.
type MeshKeys struct {
	Identity *Identity
	mu       sync.Mutex
	key      *ecdh.PrivateKey
	issued   time.Time
	edge     string
}

const meshLifetime = 30 * 24 * time.Hour

// Binding signs only a validated assignment for the enrolled machine. A new
// connection after key expiry gets a fresh pair; existing sessions end at expiry.
func (m *MeshKeys) Binding(machine, keyID string, ip netip.Addr, now time.Time) (*ecdh.PrivateKey, policy.Envelope, error) {
	if m.Identity == nil || len(m.Identity.Ed25519Private) != ed25519.PrivateKeySize || machine == "" || keyID != m.Identity.KeyID() || !mesh.NodeIP(ip) || now.IsZero() {
		return nil, policy.Envelope{}, errors.New("invalid mesh enrollment")
	}
	return m.signBinding(machine, ip, "", now)
}

// EdgeBinding signs only the fixed address of a dedicated Portal-attested
// service. Its MeshKeys instance must not be shared with another identity.
func (m *MeshKeys) EdgeBinding(kind string, now time.Time) (*ecdh.PrivateKey, policy.Envelope, error) {
	ip := mesh.EdgeIP(kind)
	if !ip.IsValid() || m.Identity == nil || len(m.Identity.Ed25519Private) != ed25519.PrivateKeySize || now.IsZero() {
		return nil, policy.Envelope{}, errors.New("invalid mesh edge")
	}
	return m.signBinding(kind, ip, kind, now)
}

func (m *MeshKeys) signBinding(machine string, ip netip.Addr, edge string, now time.Time) (*ecdh.PrivateKey, policy.Envelope, error) {
	var empty policy.Envelope
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.key != nil && m.edge != edge {
		return nil, empty, errors.New("invalid mesh enrollment")
	}
	now = now.UTC().Truncate(time.Second)
	if m.key == nil || now.Before(m.issued) || !now.Before(m.issued.Add(meshLifetime)) {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, empty, err
		}
		m.key, m.issued, m.edge = key, now, edge
	}
	pin, err := m.Identity.PinnedKey()
	if err != nil {
		return nil, empty, err
	}
	raw, err := jcs.Marshal(mesh.Key{Type: mesh.KeyType, Node: machine, IP: ip, PublicKey: policy.EncodeBase64URL(m.key.PublicKey().Bytes()), IssuedAt: policy.NewTimestamp(m.issued), ExpiresAt: policy.NewTimestamp(m.issued.Add(meshLifetime))})
	if err != nil {
		return nil, empty, err
	}
	sig, err := policy.SignEd25519(pin, m.Identity.Ed25519Private, raw)
	if err != nil {
		return nil, empty, err
	}
	return m.key, policy.NewEnvelope(raw, sig), nil
}
