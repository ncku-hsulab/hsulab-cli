package directory

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// maxPortalKeysBody bounds the P2 response read from the Portal origin.
const maxPortalKeysBody = 64 << 10

// PortalKeysPath is Portal's public P2 path (CONNECT-BRIDGE P2).
const PortalKeysPath = "/api/v1/connect-bridge/stream-keys"

// JWK is one Portal key from P2: kid is the key ID and x the raw Ed25519 public key.
type JWK struct {
	KID string `json:"kid"`
	X   string `json:"x"`
}

// PortalKeys is Portal's published key set (P2), and the form in which it is kept on disk. The two lists have
// different powers, and a key of one never counts as a key of the other.
type PortalKeys struct {
	// Keys are the STREAM keys. They sign directory snapshots and proofs.
	Keys []JWK `json:"keys"`
	// MemberKeys sign only the links that add a member's Passkey (PROTOCOL.md 12.35). An older Portal lists none.
	MemberKeys []JWK `json:"memberKeys,omitempty"`
}

// KeySet holds the Portal keys this daemon trusts: exactly the set last fetched from the Portal origin
// (AcceptOrigin). It is persisted, so a restart can verify a proof or a chain before its first fetch.
type KeySet struct {
	mu     sync.Mutex
	path   string
	stream map[string]ed25519.PublicKey
	member map[string]ed25519.PublicKey
	// missing holds one signal while a chain has named a member key that is not in the set (MemberKeyMissing).
	missing chan struct{}
}

// ErrUntrustedKey means the proof names a key the daemon does not trust.
var ErrUntrustedKey = errors.New("directory: untrusted key")

// OpenKeySet loads the persisted set at path. A missing file is an empty set. A file that does not decode is an
// error: the daemon then fails closed.
func OpenKeySet(path string) (*KeySet, error) {
	k := &KeySet{path: path}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return k, nil
	}
	if err != nil {
		return nil, err
	}
	var set PortalKeys
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("directory: decode %s: %w", path, err)
	}
	if k.stream, k.member, err = decodePortalKeys(set); err != nil {
		return nil, err
	}
	return k, nil
}

// Trusted returns the trusted STREAM key IDs, sorted (for status output and tests).
func (k *KeySet) Trusted() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Sorted(maps.Keys(k.stream))
}

// MemberKey answers policy.Verifier.MemberKey. An unknown key is not trusted, and MemberKeyMissing then signals.
func (k *KeySet) MemberKey(id string) (ed25519.PublicKey, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if key, ok := k.member[id]; ok {
		return key, true
	}
	select {
	case k.missingLocked() <- struct{}{}:
	default: // The signal is already waiting.
	}
	return nil, false
}

// MemberKeyMissing signals that a chain named a member key the set does not hold, so the set may be out of date.
func (k *KeySet) MemberKeyMissing() <-chan struct{} {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.missingLocked()
}

// missingLocked makes the channel on first use, so the zero KeySet is ready. The caller holds k.mu.
func (k *KeySet) missingLocked() chan struct{} {
	if k.missing == nil {
		k.missing = make(chan struct{}, 1)
	}
	return k.missing
}

// AcceptOrigin replaces the trusted set with Portal's P2 key set as fetched from the Portal origin (FetchPortalKeys):
// the HTTPS origin is the trust root. A key that is not in set is no longer trusted. A set without STREAM keys or
// with a malformed key changes nothing.
func (k *KeySet) AcceptOrigin(set PortalKeys) error {
	if len(set.Keys) == 0 {
		return errors.New("directory: empty key set")
	}
	stream, member, err := decodePortalKeys(set)
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.saveLocked(set); err != nil {
		return err
	}
	k.stream, k.member = stream, member
	return nil
}

// FetchPortalKeys reads Portal's P2 key set from the Portal origin (origin is https://host[:port]) and returns it.
// The relay never supplies these keys (PROTOCOL.md 12.1c, H2). A non-200 answer, an oversized body or a body
// without STREAM keys is an error.
func FetchPortalKeys(ctx context.Context, client *http.Client, origin string) (PortalKeys, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return PortalKeys{}, fmt.Errorf("directory: portal origin %q must be an https origin", origin)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(origin, "/")+PortalKeysPath, nil)
	if err != nil {
		return PortalKeys{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return PortalKeys{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return PortalKeys{}, fmt.Errorf("directory: portal keys status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPortalKeysBody+1))
	if err != nil {
		return PortalKeys{}, err
	}
	if len(raw) > maxPortalKeysBody {
		return PortalKeys{}, errors.New("directory: portal keys response too large")
	}
	var set PortalKeys
	if err := json.Unmarshal(raw, &set); err != nil {
		return PortalKeys{}, fmt.Errorf("directory: portal keys: %w", err)
	}
	if len(set.Keys) == 0 {
		return PortalKeys{}, errors.New("directory: portal keys: empty set")
	}
	return set, nil
}

// decodePortalKeys decodes both lists. A key that is in both would have both powers, so such a set is refused.
func decodePortalKeys(set PortalKeys) (stream, member map[string]ed25519.PublicKey, err error) {
	if stream, err = decodeKeys(set.Keys); err != nil {
		return nil, nil, err
	}
	if member, err = decodeKeys(set.MemberKeys); err != nil {
		return nil, nil, err
	}
	for id := range member {
		if _, both := stream[id]; both {
			return nil, nil, fmt.Errorf("directory: key %s is listed as a stream key and as a member key", id)
		}
	}
	return stream, member, nil
}

func decodeKeys(list []JWK) (map[string]ed25519.PublicKey, error) {
	keys := make(map[string]ed25519.PublicKey, len(list))
	for _, j := range list {
		key, err := decodeKey(j)
		if err != nil {
			return nil, err
		}
		keys[j.KID] = key
	}
	return keys, nil
}

func decodeKey(j JWK) (ed25519.PublicKey, error) {
	raw, err := policy.DecodeBase64URL(j.X)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("directory: key %s is not an Ed25519 key", j.KID)
	}
	if policy.KeyIDFor(raw) != j.KID {
		return nil, fmt.Errorf("directory: key id %s does not match its key", j.KID)
	}
	return ed25519.PublicKey(raw), nil
}

// Verify checks the proof's signature over the body bytes as received, with a key of the trusted set, and parses the
// snapshot.
func (k *KeySet) Verify(p Proof) (Snapshot, error) {
	if err := k.verifySignature(p); err != nil {
		return Snapshot{}, err
	}
	var snap Snapshot
	if err := json.Unmarshal([]byte(p.Body), &snap); err != nil {
		return Snapshot{}, fmt.Errorf("directory: snapshot body: %w", err)
	}
	if snap.Format != 1 || snap.KeyID != p.KID {
		return Snapshot{}, errors.New("directory: snapshot format or key does not match")
	}
	return snap, nil
}

// verifySignature is the one check of a Portal proof. Only a STREAM key signs proofs.
func (k *KeySet) verifySignature(p Proof) error {
	k.mu.Lock()
	pub, ok := k.stream[p.KID]
	k.mu.Unlock()
	if !ok {
		return ErrUntrustedKey
	}
	sig, err := policy.DecodeBase64URL(p.Signature)
	if err != nil || policy.EncodeBase64URL(sig) != p.Signature || !ed25519.Verify(pub, []byte(p.Body), sig) {
		return errors.New("directory: stream signature does not verify")
	}
	return nil
}

// saveLocked persists set as the trusted set. The caller holds k.mu.
func (k *KeySet) saveLocked(set PortalKeys) error {
	if k.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(set, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(k.path, data)
}
