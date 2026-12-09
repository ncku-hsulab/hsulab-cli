// Package directory verifies the Portal's signed directory snapshot (CONNECT-BRIDGE P1) so that a
// daemon can evaluate role membership and admin status offline. This is the documented weaker
// case: roles and admin come from Portal, not from Connect (PROTOCOL U-follow-ups, user decision).
//
// Trust (PROTOCOL.md 12.1c, H2): the Portal stream keys (P2) come only from the Portal origin this
// machine was installed with, over HTTPS (FetchStreamKeys). The relay never supplies keys. A key
// outside that set is trusted only through an endorsement chain in a signed snapshot from a key that
// is already trusted, or through a machine-signer pin (PortalKeyPin).
//
// Freshness (PROTOCOL.md 12.1c, H1): a snapshot is judged by the issuedAt that Portal signed into its
// body, never by when it arrived. It counts for CacheTTL after issuedAt, and issuedAt may not be more
// than maxClockSkew ahead. The highest generation accepted, with its issuedAt, is kept on disk, so an
// earlier generation is refused after a restart too.
package directory

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// CacheTTL is how long a verified snapshot is trusted for role decisions, counted from its issuedAt.
const CacheTTL = 5 * time.Minute

// maxClockSkew is how far a snapshot's issuedAt may lie ahead of this machine's clock.
const maxClockSkew = 2 * time.Minute

// maxStreamKeysBody bounds the P2 response read from the Portal origin.
const maxStreamKeysBody = 64 << 10

// StreamKeysPath is Portal's public P2 path (CONNECT-BRIDGE P2).
const StreamKeysPath = "/api/v1/connect-bridge/stream-keys"

// Errors from Cache.Put. A refused snapshot leaves the held state unchanged.
var (
	ErrNoIssuedAt     = errors.New("directory: snapshot has no issuedAt")
	ErrSnapshotStale  = errors.New("directory: snapshot issuedAt is older than CacheTTL")
	ErrSnapshotFuture = errors.New("directory: snapshot issuedAt is in the future")
	ErrSnapshotOlder  = errors.New("directory: snapshot is older than the highest one accepted")
)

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

// Snapshot is the verified P1 body that role decisions use. IssuedAt is the time Portal signed the body
// (RFC 3339, UTC, milliseconds); it is inside the signature.
type Snapshot struct {
	Format     int    `json:"format"`
	Generation uint64 `json:"generation"`
	KeyID      string `json:"keyId"`
	IssuedAt   string `json:"issuedAt"`
	Users      []User `json:"users"`
	Roles      []Role `json:"roles"`
	// AdminRoster is Portal's signed administrator roster, every version ascending (hsulab.admin-roster/1). It is
	// empty before the genesis exists. It is used only when AdminRosterGenesis is pinned (roster.go).
	AdminRoster []policy.Envelope `json:"adminRoster"`
	// Revocations are Portal's device-key revocations (see SnapshotRevocation). The body is signed, so a relay cannot
	// drop them.
	Revocations []SnapshotRevocation `json:"revocations,omitempty"`
	// ChainRoots is each user's current chain root as Portal holds it (Connect's per-user counter in Generation). A
	// chain whose root is not the listed one grants nothing (ChainRootAllowed). An absent list or entry changes nothing.
	ChainRoots []ChainRoot `json:"chainRoots,omitempty"`
}

// ChainRoot is one user's current chain root in the snapshot: the Passkey key ID the person's device chains must
// start from.
type ChainRoot struct {
	UserID     string `json:"userId"`
	RootKeyID  string `json:"rootKeyId"`
	Generation uint64 `json:"generation"`
}

// Issued returns the snapshot's issuedAt. A snapshot without one is refused.
func (s Snapshot) Issued() (time.Time, error) {
	if s.IssuedAt == "" {
		return time.Time{}, ErrNoIssuedAt
	}
	t, err := time.Parse(time.RFC3339Nano, s.IssuedAt)
	if err != nil {
		return time.Time{}, fmt.Errorf("directory: snapshot issuedAt: %w", err)
	}
	return t, nil
}

// User is one account in the snapshot. Roles holds role IDs. Admin is Portal's explicit administrator
// indicator (P1 users[].admin): administrator status never comes from a role's name (PROTOCOL 12.1,
// I2 questions).
type User struct {
	ID string `json:"id"`
	// Username is the Portal username, the same-name SSH default (policy.DefaultSSHAccount).
	Username string `json:"username"`
	Status   string `json:"status"`
	Admin    bool   `json:"admin"`
	// Automation marks an automation test account (P1 users[].automation). Such an account is never an administrator
	// under the signed roster.
	Automation bool     `json:"automation"`
	Roles      []string `json:"roles"`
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

// AcceptOrigin takes Portal's P2 key set as fetched from the Portal origin (FetchStreamKeys). Every key in it
// is trusted: the HTTPS origin is the trust root. Keys already trusted stay trusted, so a key that leaves the
// set keeps verifying the snapshots it signed until an endorsement or a pin says otherwise.
func (k *KeySet) AcceptOrigin(keys []JWK) error {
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
	prev := k.trusted
	next := make(map[string]trustedKey, len(prev)+len(decoded))
	for id, t := range prev {
		next[id] = t
	}
	for id, pub := range decoded {
		k.known[id] = pub
		if _, ok := next[id]; !ok {
			next[id] = trustedKey{pub: pub}
		}
	}
	k.trusted = next
	if err := k.saveLocked(); err != nil {
		k.trusted = prev
		return err
	}
	return nil
}

// FetchStreamKeys reads Portal's P2 key set from the Portal origin (origin is https://host[:port]) and returns it.
// The relay never supplies these keys (PROTOCOL.md 12.1c, H2). A non-200 answer, an oversized body or a body
// without keys is an error.
func FetchStreamKeys(ctx context.Context, client *http.Client, origin string) ([]JWK, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("directory: portal origin %q must be an https origin", origin)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(origin, "/")+StreamKeysPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("directory: stream keys status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxStreamKeysBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxStreamKeysBody {
		return nil, errors.New("directory: stream keys response too large")
	}
	var set struct {
		Keys []JWK `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, fmt.Errorf("directory: stream keys: %w", err)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("directory: stream keys: empty set")
	}
	return set.Keys, nil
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

// Cache keeps the latest verified snapshot for CacheTTL, counted from its issuedAt. It implements
// policystore.Directory. With a path it also keeps, on disk, the watermark (the highest accepted generation and its
// issuedAt), the accepted administrator roster chain, and the device-key revocation positions it has resolved.
type Cache struct {
	mu   sync.Mutex
	now  func() time.Time
	path string
	snap Snapshot
	// at is the issuedAt of snap: freshness runs from it, never from when the snapshot arrived.
	at time.Time
	// received is when the last snapshot was accepted here (not its issuedAt). Staleness warnings run from it (M-2).
	received time.Time
	have     bool
	mark     watermark
	// roster is the pinned genesis and verifier (empty genesis: legacy administrators). good is the last roster state
	// accepted, and chain is the envelope chain that proves it (versions 1..good.Version).
	roster rosterConfig
	good   *policy.RosterState
	chain  []policy.Envelope
	// relayEnvs is the roster chain the relay sent. It is verified with the snapshot's copy, never trusted alone.
	relayEnvs []policy.Envelope
	// floor is the highest accepted roster version and its hash. With no good state (a persisted chain that no longer
	// verifies), a source must supply a chain that reaches it before any roster is accepted again (roster.go).
	floor *rosterFloor
	// conflict is the fork the roster copies disagree on, nil when they agree. It is recomputed from the copies whenever
	// they change, so it is not persisted; while it is set, good stays in force and nothing advances (roster.go).
	conflict *rosterConflict
	// conflictLogged records the conflicts already logged, so each is logged once.
	conflictLogged map[string]bool
	// history is the per-version state of the accepted chain (rosterHistoryLocked), valid for historyHead.
	history     []policy.RosterState
	historyHead string
	// snapSigned are the verified-candidate documents of the held snapshot (see SnapshotRevocation).
	snapSigned []policy.Envelope
	// revs holds, per device key, the lowest position any verified document established. Only lowered.
	revs map[string]policy.RevokedKey
	// conflicts maps a device key to the chain length at which its verified documents disagree about the head.
	conflicts map[string]uint64
	// warned records the unsigned revocations already logged (see NoteUnsigned).
	warned map[string]bool
}

// watermark is the highest snapshot accepted. The accepted administrator roster is kept beside it (Cache.good).
type watermark struct {
	generation uint64
	issued     time.Time
	set        bool
}

// watermarkFile is the directory state on disk, kept root-only. Once a roster is accepted, its full chain is stored, so
// a restart replays it from the pinned genesis before any source is read. Revocations are the lowest positions.
type watermarkFile struct {
	Generation uint64      `json:"generation"`
	IssuedAt   string      `json:"issuedAt"`
	Roster     *rosterFile `json:"roster,omitempty"`
	// RosterChain is the accepted roster chain, version 1 first. A file written before it existed has only Roster,
	// which is then the base the chain is extended from.
	RosterChain []policy.Envelope `json:"rosterChain,omitempty"`
	// RosterFloor is the highest accepted roster version and hash. It is kept apart from the chain, so a chain that no
	// longer verifies still leaves the floor in force.
	RosterFloor *rosterFloor `json:"rosterFloor,omitempty"`
	// Revocations maps each revoked device key to its lowest verified position (policy.RevokedKey).
	Revocations map[string]policy.RevokedKey `json:"revocations,omitempty"`
	// RevocationConflicts maps a device key to the chain length its verified documents disagree on (see ConflictHead).
	RevocationConflicts map[string]uint64 `json:"revocationConflicts,omitempty"`
}

// rosterFloor is a roster version and the hash of its envelope: a source's chain must reach it with the same hash.
type rosterFloor struct {
	Version uint64 `json:"version"`
	Hash    string `json:"hash"`
}

// rosterFile is the persisted policy.RosterState: the accepted version, its envelope hash (policy.RosterHash), the
// administrators with the chain root each one must log in through, and the version's issuedAt.
type rosterFile struct {
	Version  uint64               `json:"version"`
	Hash     string               `json:"hash"`
	IssuedAt policy.Timestamp     `json:"issuedAt"`
	Admins   []policy.SignerChain `json:"admins"`
}

// NewCache returns an empty cache without persistence; now is the clock (nil uses time.Now).
func NewCache(now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{now: now, revs: map[string]policy.RevokedKey{}}
}

// OpenCache returns a cache whose state is kept at path. A missing file is an empty state; a file that does not decode
// is an error, so the daemon fails closed on directory decisions.
func OpenCache(path string, now func() time.Time) (*Cache, error) {
	c := NewCache(now)
	c.path = path
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	var f watermarkFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("directory: decode %s: %w", path, err)
	}
	issued, err := time.Parse(time.RFC3339Nano, f.IssuedAt)
	if err != nil {
		return nil, fmt.Errorf("directory: decode %s: issuedAt: %w", path, err)
	}
	c.mark = watermark{generation: f.Generation, issued: issued, set: true}
	if f.RosterFloor != nil {
		if f.RosterFloor.Version == 0 || f.RosterFloor.Hash == "" {
			return nil, fmt.Errorf("directory: decode %s: roster floor is incomplete", path)
		}
		c.floor = f.RosterFloor
	}
	switch {
	case len(f.RosterChain) > 0:
		// The chain is the authority; SetAdminRoster replays it from the pinned genesis.
		c.chain = f.RosterChain
	case f.Roster != nil:
		r := f.Roster
		if r.Version == 0 || r.Hash == "" || r.IssuedAt.IsZero() {
			return nil, fmt.Errorf("directory: decode %s: roster state is incomplete", path)
		}
		c.good = &policy.RosterState{Version: r.Version, Hash: r.Hash, Admins: r.Admins, IssuedAt: r.IssuedAt}
		c.floor = &rosterFloor{Version: r.Version, Hash: r.Hash}
	}
	for id, at := range f.Revocations {
		if at.ChainSeq < 1 || at.HeadHash == "" {
			return nil, fmt.Errorf("directory: decode %s: revocation of %s has no position", path, id)
		}
		c.revs[id] = at
	}
	for id, n := range f.RevocationConflicts {
		if n < 1 {
			return nil, fmt.Errorf("directory: decode %s: conflict of %s has no chain length", path, id)
		}
	}
	c.conflicts = f.RevocationConflicts
	return c, nil
}

// Put stores a snapshot that Verify accepted, after the freshness and ordering checks: its issuedAt is at most
// CacheTTL old and at most maxClockSkew ahead of the clock, and its generation is not below the highest one
// accepted (an equal generation needs an issuedAt that is not earlier). The watermark is written before the
// snapshot is held, so a snapshot the daemon could not remember is not held either.
// LastRefresh is when a snapshot was last accepted, and false before the first one.
func (c *Cache) LastRefresh() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.received, !c.received.IsZero()
}

func (c *Cache) Put(s Snapshot) error {
	issued, err := s.Issued()
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if issued.After(now.Add(maxClockSkew)) {
		return ErrSnapshotFuture
	}
	if now.Sub(issued) > CacheTTL {
		return ErrSnapshotStale
	}
	if c.mark.set {
		if s.Generation < c.mark.generation || (s.Generation == c.mark.generation && issued.Before(c.mark.issued)) {
			return ErrSnapshotOlder
		}
	}
	// The administrator roster is checked in the same snapshot; a refusal keeps the last good state and does not
	// refuse the snapshot itself (roles and names still come from it).
	held, chain, conflict := c.good, c.chain, c.conflict
	if c.rosterOn() {
		var good *policy.RosterState
		var goodChain []policy.Envelope
		good, goodChain, conflict = c.evaluateRosterLocked(s.AdminRoster)
		if good != nil {
			held, chain = good, goodChain
		}
	}
	next := watermark{generation: s.Generation, issued: issued, set: true}
	floor := c.floorFor(held)
	if c.path != "" {
		if err := c.saveLocked(next, held, chain, floor, c.revs, c.conflicts); err != nil {
			return err
		}
	}
	c.mark = next
	c.snap, c.at, c.have = s, issued, true
	c.received = c.now()
	c.good, c.chain, c.floor, c.conflict = held, chain, floor, conflict
	var unsigned []SnapshotRevocation
	c.snapSigned, unsigned = snapshotRevocations(s.Revocations)
	for _, u := range unsigned {
		c.noteUnsignedLocked("snapshot", u.KeyID, u.ChainSeq, u.HeadHash)
	}
	return nil
}

// FreshUntil returns when the held snapshot stops being fresh. ok is false when none is held.
func (c *Cache) FreshUntil() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.have {
		return time.Time{}, false
	}
	return c.at.Add(CacheTTL), true
}

// Fresh reports whether a snapshot is held and still inside CacheTTL of its issuedAt.
func (c *Cache) Fresh() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.have && c.now().Sub(c.at) <= CacheTTL
}

// floorFor returns the roster floor after good is accepted: good itself, or the floor already held when none is.
func (c *Cache) floorFor(good *policy.RosterState) *rosterFloor {
	if good != nil {
		return &rosterFloor{Version: good.Version, Hash: good.Hash}
	}
	return c.floor
}

// saveLocked writes the whole directory state to the watermark file. The caller holds c.mu.
func (c *Cache) saveLocked(w watermark, roster *policy.RosterState, chain []policy.Envelope, floor *rosterFloor, revs map[string]policy.RevokedKey, conflicts map[string]uint64) error {
	f := watermarkFile{Generation: w.generation, IssuedAt: w.issued.UTC().Format(time.RFC3339Nano), RosterFloor: floor}
	if roster != nil {
		f.Roster = &rosterFile{Version: roster.Version, Hash: roster.Hash, IssuedAt: roster.IssuedAt, Admins: roster.Admins}
		f.RosterChain = chain
	}
	if len(revs) > 0 {
		f.Revocations = revs
	}
	if len(conflicts) > 0 {
		f.RevocationConflicts = conflicts
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(c.path, data)
}

// writeFileAtomic replaces path with data through a synced temporary file, so a crash leaves the old or the new state,
// never a partial one. The file stays root-only (0600).
func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := writeSynced(tmp, data); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// writeSynced writes data to path as a new root-only file and syncs it before returning. A close error is reported.
func writeSynced(path string, data []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	if err = f.Chmod(0o600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

// UserDisabled reports whether the latest verified snapshot lists userID as not ACTIVE. Unlike Member it does not need
// a fresh snapshot: a disabled user keeps no owner rights even when the snapshot is stale (M1). An absent user is not
// reported here.
func (c *Cache) UserDisabled(userID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.have {
		return false
	}
	u := c.userLocked(userID)
	return u != nil && u.Status != "ACTIVE"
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
		// Admin means admin && status ACTIVE (the status check above). With the roster in force the flag is not the
		// rule: IsAdmin binds the chain root and the roster, so this reports false.
		return append([]string(nil), u.Roles...), !c.rosterOn() && u.Admin, true
	}
	return nil, false, false
}

// Admins returns the IDs of the administrators of a fresh snapshot (AdminChains) and when that list stops being
// fresh. ok is false without a fresh snapshot, so administrator access fails closed.
func (c *Cache) Admins() (ids []string, freshUntil time.Time, ok bool) {
	chains, until, ok := c.AdminChains()
	for _, sc := range chains {
		ids = append(ids, sc.UserID)
	}
	return ids, until, ok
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
	return fresh && slices.Contains(ids, rootKeyID) && c.ChainRootAllowed(userID, rootKeyID)
}

// ChainRootAllowed reports whether a chain of userID whose root is rootKeyID may grant anything, by the latest
// verified snapshot (its chainRoots). When the snapshot names a root for the user, only that root is allowed: a
// reset that replaced the root leaves the old chain with nothing. When it names none, the answer is yes (the rule
// before the list existed). Without any snapshot it is yes too; the other checks then fail closed.
func (c *Cache) ChainRootAllowed(userID, rootKeyID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.chainRootAllowedLocked(userID, rootKeyID)
}

// chainRootAllowedLocked is ChainRootAllowed for a caller that holds c.mu.
func (c *Cache) chainRootAllowedLocked(userID, rootKeyID string) bool {
	if !c.have {
		return true
	}
	for _, cr := range c.snap.ChainRoots {
		if cr.UserID == userID {
			return cr.RootKeyID == rootKeyID
		}
	}
	return true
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
