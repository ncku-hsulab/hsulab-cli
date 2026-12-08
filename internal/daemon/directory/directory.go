// Package directory verifies the Portal's signed directory snapshot (CONNECT-BRIDGE P1) so that a
// daemon can evaluate role membership and admin status offline. This is the documented weaker
// case: roles and admin come from Portal, not from Connect (PROTOCOL U-follow-ups, user decision).
//
// Trust: the Portal stream key set (P2) is trusted on first use. Later key sets may add a key only
// when that key was announced under a trusted key; keys missing from a later set are retired.
// A snapshot is accepted only when its signature verifies under a trusted key, and it stays usable
// for CacheTTL after it arrives. After that a daemon has no roles and no admin status.
package directory

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// CacheTTL is how long a verified snapshot is trusted for role decisions.
const CacheTTL = 5 * time.Minute

// JWK is one Portal stream key from P2: kid is the key ID and x the raw Ed25519 public key.
type JWK struct {
	KID string `json:"kid"`
	X   string `json:"x"`
}

// Proof is the signed snapshot as the relay forwards it: the canonical body text, the signature
// over its UTF-8 bytes, and the key that made it.
type Proof struct {
	Body      string `json:"body"`
	Signature string `json:"signature"`
	KID       string `json:"kid"`
}

// Snapshot is the verified P1 body that role decisions use.
type Snapshot struct {
	Format     int    `json:"format"`
	Generation uint64 `json:"generation"`
	KeyID      string `json:"keyId"`
	Users      []User `json:"users"`
	Roles      []Role `json:"roles"`
}

// User is one account in the snapshot. Roles holds role IDs. Admin is Portal's explicit administrator
// indicator (P1 users[].admin): administrator status never comes from a role's name (PROTOCOL 12.1,
// I2 questions).
type User struct {
	ID string `json:"id"`
	// Username is the Portal username, the same-name SSH default (policy.DefaultSSHAccount).
	Username string   `json:"username"`
	Status   string   `json:"status"`
	Admin    bool     `json:"admin"`
	Roles    []string `json:"roles"`
	// PasskeyKeyIDs are the signing-capable Passkey key IDs (`sha256:` + hex) of this user (PROTOCOL.md 12.1a, P1).
	// A chain root counts as this person's only when it is one of them. A missing field is an empty list.
	PasskeyKeyIDs []string `json:"passkeyKeyIds"`
}

// Role names a role by ID.
type Role struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// StreamKey is one entry of the signed snapshot's streamKeys (CONNECT-BRIDGE P1, Portal commit
// 06dd1c6). Endorsement is an Ed25519 signature by PrevKID over the JCS of {kid, notBefore,
// prevKid, x}; it is nil for the first key and after an emergency rotation.
type StreamKey struct {
	KID         string  `json:"kid"`
	X           string  `json:"x"`
	NotBefore   string  `json:"notBefore"`
	NotAfter    *string `json:"notAfter"`
	PrevKID     string  `json:"prevKid"`
	Endorsement *string `json:"endorsement"`
}

// maxStreamKeys bounds the streamKeys list (Portal: at most 14 entries).
const maxStreamKeys = 14

// KeySet holds the trusted Portal stream keys. It is persisted, so a restart keeps the rotation
// state. Trust grows only through verified endorsement chains from a trusted key, or through a
// machine-signer pin (PortalKeyPin). The first P2 set is trusted on first use when nothing is held.
type KeySet struct {
	mu      sync.Mutex
	path    string
	now     func() time.Time
	trusted map[string]trustedKey
	// known holds key material seen in P2 sets and streamKeys. It is not trust: a kid here becomes
	// trusted only through a chain or a pin, and its material is self-certifying (kid = hash of x).
	known    map[string]ed25519.PublicKey
	pinnedAt time.Time
}

type trustedKey struct {
	pub      ed25519.PublicKey
	notAfter time.Time // zero when unknown or open
}

// ErrUntrustedKey means the proof names a key the daemon does not trust.
var ErrUntrustedKey = errors.New("directory: untrusted key")

// ErrPinStale means a PortalKeyPin is not newer than the last accepted pin.
var ErrPinStale = errors.New("directory: portal key pin is not newer than the last pin")

type persistedKey struct {
	KID      string `json:"kid"`
	X        string `json:"x"`
	NotAfter string `json:"notAfter,omitempty"`
}

type keySetFile struct {
	Trusted  []persistedKey `json:"trusted"`
	PinnedAt string         `json:"pinnedAt,omitempty"`
}

// OpenKeySet loads the persisted trusted set at path. A missing file is an empty set. A file that
// does not decode is an error: the daemon then fails closed on directory decisions.
func OpenKeySet(path string, now func() time.Time) (*KeySet, error) {
	if now == nil {
		now = time.Now
	}
	k := &KeySet{path: path, now: now, trusted: map[string]trustedKey{}, known: map[string]ed25519.PublicKey{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return k, nil
	}
	if err != nil {
		return nil, err
	}
	var f keySetFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("directory: decode %s: %w", path, err)
	}
	for _, t := range f.Trusted {
		pub, err := decodeKey(JWK{KID: t.KID, X: t.X})
		if err != nil {
			return nil, err
		}
		tk := trustedKey{pub: pub}
		if t.NotAfter != "" {
			tk.notAfter, _ = time.Parse(time.RFC3339Nano, t.NotAfter)
		}
		k.trusted[t.KID] = tk
		k.known[t.KID] = pub
	}
	if f.PinnedAt != "" {
		k.pinnedAt, _ = time.Parse(time.RFC3339Nano, f.PinnedAt)
	}
	return k, nil
}

// init creates the maps of a zero KeySet. The caller holds k.mu.
func (k *KeySet) init() {
	if k.trusted == nil {
		k.trusted = map[string]trustedKey{}
	}
	if k.known == nil {
		k.known = map[string]ed25519.PublicKey{}
	}
}

func (k *KeySet) clock() time.Time {
	if k.now != nil {
		return k.now()
	}
	return time.Now()
}

// Trusted returns the trusted key IDs, sorted (for status output and tests).
func (k *KeySet) Trusted() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]string, 0, len(k.trusted))
	for id := range k.trusted {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// AcceptSet takes Portal's P2 key set. The material is remembered; trust is not changed, except
// the first set, which is trusted on first use when no trusted key is held yet.
func (k *KeySet) AcceptSet(keys []JWK) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.init()
	if len(keys) == 0 {
		return errors.New("directory: empty key set")
	}
	decoded := map[string]ed25519.PublicKey{}
	for _, j := range keys {
		pub, err := decodeKey(j)
		if err != nil {
			return err
		}
		decoded[j.KID] = pub
	}
	for id, pub := range decoded {
		k.known[id] = pub
	}
	if len(k.trusted) == 0 {
		for id, pub := range decoded {
			k.trusted[id] = trustedKey{pub: pub}
		}
		return k.saveLocked()
	}
	return nil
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

// Verify checks the proof's signature over the body bytes as received and parses the snapshot.
// A proof signed by an untrusted kid is accepted only when the body's streamKeys hold a verified
// endorsement chain from a trusted key to it; the chain's keys are then trusted and persisted.
func (k *KeySet) Verify(p Proof) (Snapshot, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.init()
	now := k.clock()
	var add map[string]trustedKey
	entry, ok := k.trusted[p.KID]
	if ok && !entry.notAfter.IsZero() && now.After(entry.notAfter) {
		return Snapshot{}, fmt.Errorf("directory: key %s is retired", p.KID)
	}
	pub := entry.pub
	if !ok {
		chain, err := k.chainLocked(p.KID, p.Body, now)
		if err != nil {
			return Snapshot{}, ErrUntrustedKey
		}
		add = chain
		pub = chain[p.KID].pub
	}
	sig, err := policy.DecodeBase64URL(p.Signature)
	if err != nil || !ed25519.Verify(pub, []byte(p.Body), sig) {
		return Snapshot{}, errors.New("directory: snapshot signature does not verify")
	}
	var snap Snapshot
	if err := json.Unmarshal([]byte(p.Body), &snap); err != nil {
		return Snapshot{}, fmt.Errorf("directory: snapshot body: %w", err)
	}
	if snap.Format != 1 || snap.KeyID != p.KID {
		return Snapshot{}, errors.New("directory: snapshot format or key does not match")
	}
	if len(add) > 0 {
		for id, tk := range add {
			k.trusted[id] = tk
			k.known[id] = tk.pub
		}
		if err := k.saveLocked(); err != nil {
			for id := range add {
				delete(k.trusted, id)
			}
			return Snapshot{}, err
		}
	}
	return snap, nil
}

// chainLocked walks the body's streamKeys from the trusted keys to target. Entries are considered
// in list order and the list stops at the first entry without an endorsement (Portal commit
// 06dd1c6). Each endorsement must verify under its prevKid and be inside its validity window.
func (k *KeySet) chainLocked(target, body string, now time.Time) (map[string]trustedKey, error) {
	var b struct {
		StreamKeys []StreamKey `json:"streamKeys"`
	}
	if err := json.Unmarshal([]byte(body), &b); err != nil {
		return nil, err
	}
	if len(b.StreamKeys) > maxStreamKeys {
		return nil, errors.New("directory: too many streamKeys")
	}
	var entries []StreamKey
	for _, e := range b.StreamKeys {
		if e.Endorsement == nil {
			break
		}
		entries = append(entries, e)
	}
	found := map[string]trustedKey{}
	reachable := func(id string) (ed25519.PublicKey, bool) {
		if t, ok := k.trusted[id]; ok {
			return t.pub, true
		}
		if t, ok := found[id]; ok {
			return t.pub, true
		}
		return nil, false
	}
	for progress := true; progress; {
		progress = false
		for _, e := range entries {
			if _, done := reachable(e.KID); done {
				continue
			}
			prev, ok := reachable(e.PrevKID)
			if !ok {
				continue
			}
			pub, notAfter, err := verifyEndorsement(e, prev, now)
			if err != nil {
				continue
			}
			found[e.KID] = trustedKey{pub: pub, notAfter: notAfter}
			progress = true
		}
	}
	if _, ok := found[target]; !ok {
		return nil, ErrUntrustedKey
	}
	return found, nil
}

// verifyEndorsement checks one streamKeys entry: its key matches its kid, the endorsement verifies
// under prevKid over JCS({kid, notBefore, prevKid, x}), and now is not before notBefore.
func verifyEndorsement(e StreamKey, prev ed25519.PublicKey, now time.Time) (ed25519.PublicKey, time.Time, error) {
	pub, err := decodeKey(JWK{KID: e.KID, X: e.X})
	if err != nil {
		return nil, time.Time{}, err
	}
	nb, err := time.Parse(time.RFC3339Nano, e.NotBefore)
	if err != nil || now.Before(nb) {
		return nil, time.Time{}, errors.New("directory: key not yet valid")
	}
	var notAfter time.Time
	if e.NotAfter != nil {
		na, err := time.Parse(time.RFC3339Nano, *e.NotAfter)
		if err != nil {
			return nil, time.Time{}, err
		}
		if !now.Before(na) {
			return nil, time.Time{}, errors.New("directory: key retired")
		}
		notAfter = na
	}
	msg, err := jcs.Marshal(map[string]string{"kid": e.KID, "notBefore": e.NotBefore, "prevKid": e.PrevKID, "x": e.X})
	if err != nil {
		return nil, time.Time{}, err
	}
	sig, err := policy.DecodeBase64URL(*e.Endorsement)
	if err != nil || !ed25519.Verify(prev, msg, sig) {
		return nil, time.Time{}, errors.New("directory: endorsement does not verify")
	}
	return pub, notAfter, nil
}

// Pin re-pins the trusted set to exactly kids, after an emergency rotation (PortalKeyPin signed
// by a pinned machine signer). Every kid needs key material already seen, and issuedAt must be
// newer than the last pin, so an old pin cannot roll the set back.
func (k *KeySet) Pin(kids []string, issuedAt time.Time) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.init()
	if len(kids) == 0 {
		return errors.New("directory: pin names no keys")
	}
	if !k.pinnedAt.IsZero() && !issuedAt.After(k.pinnedAt) {
		return ErrPinStale
	}
	next := map[string]trustedKey{}
	for _, id := range kids {
		pub, ok := k.known[id]
		if !ok {
			return fmt.Errorf("directory: pinned key %s has no material yet", id)
		}
		if policy.KeyIDFor(pub) != id {
			return fmt.Errorf("directory: pinned key %s does not match its material", id)
		}
		next[id] = trustedKey{pub: pub}
	}
	prev, prevPin := k.trusted, k.pinnedAt
	k.trusted, k.pinnedAt = next, issuedAt
	if err := k.saveLocked(); err != nil {
		k.trusted, k.pinnedAt = prev, prevPin
		return err
	}
	return nil
}

// Remember records key material from a verified streamKeys list, so a later pin can name it.
func (k *KeySet) Remember(keys []StreamKey) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.init()
	for _, e := range keys {
		if pub, err := decodeKey(JWK{KID: e.KID, X: e.X}); err == nil {
			k.known[e.KID] = pub
		}
	}
}

func (k *KeySet) saveLocked() error {
	if k.path == "" {
		return nil
	}
	var f keySetFile
	ids := make([]string, 0, len(k.trusted))
	for id := range k.trusted {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		t := k.trusted[id]
		entry := persistedKey{KID: id, X: policy.EncodeBase64URL(t.pub)}
		if !t.notAfter.IsZero() {
			entry.NotAfter = t.notAfter.UTC().Format(time.RFC3339Nano)
		}
		f.Trusted = append(f.Trusted, entry)
	}
	if !k.pinnedAt.IsZero() {
		f.PinnedAt = k.pinnedAt.UTC().Format(time.RFC3339Nano)
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(k.path), 0o700); err != nil {
		return err
	}
	tmp := k.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, k.path)
}

// Cache keeps the latest verified snapshot for CacheTTL. It implements policystore.Directory.
type Cache struct {
	mu   sync.Mutex
	now  func() time.Time
	snap Snapshot
	at   time.Time
	have bool
}

// NewCache returns an empty cache; now is the clock (nil uses time.Now).
func NewCache(now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{now: now}
}

// Put stores a snapshot that Verify accepted. A snapshot older than the one held is ignored.
func (c *Cache) Put(s Snapshot) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.have && s.Generation < c.snap.Generation {
		return
	}
	c.snap, c.at, c.have = s, c.now(), true
}

// Fresh reports whether a snapshot is held and still inside CacheTTL.
func (c *Cache) Fresh() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.have && c.now().Sub(c.at) <= CacheTTL
}

// Member returns the role IDs of an ACTIVE user and whether that user is an administrator. It
// returns ok false when no fresh snapshot exists or the user is absent or not active.
func (c *Cache) Member(userID string) (roles []string, admin bool, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.have || c.now().Sub(c.at) > CacheTTL {
		return nil, false, false
	}
	for _, u := range c.snap.Users {
		if u.ID != userID {
			continue
		}
		if u.Status != "ACTIVE" {
			return nil, false, false
		}
		// Admin means admin && status ACTIVE (the status check above).
		return append([]string(nil), u.Roles...), u.Admin, true
	}
	return nil, false, false
}

// Admins returns the IDs of the active administrators in a fresh snapshot and when that snapshot stops
// being fresh. ok is false without a fresh snapshot, so administrator access fails closed.
func (c *Cache) Admins() (ids []string, freshUntil time.Time, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.have || c.now().Sub(c.at) > CacheTTL {
		return nil, time.Time{}, false
	}
	for _, u := range c.snap.Users {
		if u.Admin && u.Status == "ACTIVE" {
			ids = append(ids, u.ID)
		}
	}
	return ids, c.at.Add(CacheTTL), true
}

// PasskeyKeyIDs returns the signing Passkey key IDs of an ACTIVE user from a fresh snapshot. fresh is false when
// no fresh snapshot is held (callers fail closed). ids is empty for an unknown or inactive user.
func (c *Cache) PasskeyKeyIDs(userID string) (ids []string, fresh bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.have || c.now().Sub(c.at) > CacheTTL {
		return nil, false
	}
	for _, u := range c.snap.Users {
		if u.ID == userID && u.Status == "ACTIVE" {
			return append([]string(nil), u.PasskeyKeyIDs...), true
		}
	}
	return nil, true
}

// PasskeyBound reports whether rootKeyID is one of the signing Passkeys of the ACTIVE user userID in a fresh
// snapshot. Directory-derived rights (roles, administrator status) apply to a chain only when its root is bound
// like this, so a self-made chain that merely names a user ID gets none (PROTOCOL.md 12.7, 12.8).
func (c *Cache) PasskeyBound(userID, rootKeyID string) bool {
	if rootKeyID == "" {
		return false
	}
	ids, fresh := c.PasskeyKeyIDs(userID)
	return fresh && slices.Contains(ids, rootKeyID)
}

// Username returns the Portal username of an active user from a fresh snapshot. ok is false when the
// snapshot is missing or stale, or the user is unknown or not active, so the same-name default fails closed.
func (c *Cache) Username(userID string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.have || c.now().Sub(c.at) > CacheTTL {
		return "", false
	}
	for _, u := range c.snap.Users {
		if u.ID == userID && u.Status == "ACTIVE" && u.Username != "" {
			return u.Username, true
		}
	}
	return "", false
}
