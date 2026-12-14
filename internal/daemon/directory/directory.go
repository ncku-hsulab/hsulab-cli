// Package directory verifies the Portal's signed directory snapshot (CONNECT-BRIDGE P1) so that a
// daemon can evaluate role membership and admin status offline. This is the documented weaker
// case: roles and admin come from Portal, not from Connect (PROTOCOL U-follow-ups, user decision).
//
// Trust (PROTOCOL.md 12.1c, H2): the Portal stream keys (P2) come only from the Portal origin this
// machine was installed with, over HTTPS with the system's certificate roots (FetchStreamKeys), as
// Teleport and Headscale trust their control server. The daemon trusts exactly the set it fetched last:
// a key that leaves the set stops verifying, and nothing accumulates. The relay never supplies keys.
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
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// CacheTTL is how long a verified snapshot is trusted for role decisions, counted from its issuedAt.
const CacheTTL = 5 * time.Minute

// RefreshBefore is how long before CacheTTL runs out the daemon asks for the next proof. Connect renews Portal's
// signature every minute, so a proof requested this early is always newer than the one held, and three more
// checks fit before the held snapshot would lapse.
const RefreshBefore = 2 * time.Minute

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
	// Automation marks an automation test account (P1 users[].automation). Such an account is never an administrator.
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

// KeySet holds the Portal stream keys this daemon trusts: exactly the set last fetched from the Portal origin
// (AcceptOrigin). It is persisted, so a restart can verify a proof before its first fetch.
type KeySet struct {
	mu   sync.Mutex
	path string
	keys map[string]ed25519.PublicKey
}

// ErrUntrustedKey means the proof names a key the daemon does not trust.
var ErrUntrustedKey = errors.New("directory: untrusted key")

// keySetFile is the persisted set, sorted by key ID.
type keySetFile struct {
	Keys []JWK `json:"keys"`
}

// OpenKeySet loads the persisted set at path. A missing file is an empty set. A file that does not decode is an
// error: the daemon then fails closed on directory decisions.
func OpenKeySet(path string) (*KeySet, error) {
	k := &KeySet{path: path, keys: map[string]ed25519.PublicKey{}}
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
	for _, j := range f.Keys {
		pub, err := decodeKey(j)
		if err != nil {
			return nil, err
		}
		k.keys[j.KID] = pub
	}
	return k, nil
}

// Trusted returns the trusted key IDs, sorted (for status output and tests).
func (k *KeySet) Trusted() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.Sorted(maps.Keys(k.keys))
}

// AcceptOrigin replaces the trusted set with Portal's P2 key set as fetched from the Portal origin (FetchStreamKeys):
// the HTTPS origin is the trust root. A key that is not in keys is no longer trusted. An empty or malformed set changes
// nothing.
func (k *KeySet) AcceptOrigin(keys []JWK) error {
	if len(keys) == 0 {
		return errors.New("directory: empty key set")
	}
	next := make(map[string]ed25519.PublicKey, len(keys))
	for _, j := range keys {
		pub, err := decodeKey(j)
		if err != nil {
			return err
		}
		next[j.KID] = pub
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := k.saveLocked(next); err != nil {
		return err
	}
	k.keys = next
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

func (k *KeySet) verifySignature(p Proof) error {
	k.mu.Lock()
	pub, ok := k.keys[p.KID]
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

// saveLocked persists keys as the trusted set. The caller holds k.mu.
func (k *KeySet) saveLocked(keys map[string]ed25519.PublicKey) error {
	if k.path == "" {
		return nil
	}
	var f keySetFile
	for _, id := range slices.Sorted(maps.Keys(keys)) {
		f.Keys = append(f.Keys, JWK{KID: id, X: policy.EncodeBase64URL(keys[id])})
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(k.path, data)
}

// Cache keeps the latest verified snapshot for CacheTTL, counted from its issuedAt. It implements
// policystore.Directory. With a path it also keeps, on disk, the watermark (the highest accepted generation and its
// issuedAt).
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
	// verifier checks the key revocation documents.
	verifier policy.Verifier
	log      *slog.Logger
	// Shared live trust sources, installed before mesh proofs are accepted.
	streamKeys  *KeySet
	revokedKeys func() map[string]policy.RevokedKey
	// snapSigned are the verified-candidate documents of the held snapshot (see SnapshotRevocation).
	snapSigned []policy.Envelope
	// warned records the unsigned revocations already logged (see NoteUnsigned).
	warned map[string]bool
}

// watermark is the highest snapshot accepted.
type watermark struct {
	generation uint64
	issued     time.Time
	set        bool
}

// watermarkFile is the directory state on disk, kept root-only.
type watermarkFile struct {
	Generation uint64 `json:"generation"`
	IssuedAt   string `json:"issuedAt"`
}

// SetVerifier sets the verifier the key revocation documents are checked with, and the logger. It must be called
// before snapshots arrive.
func (c *Cache) SetVerifier(v policy.Verifier, log *slog.Logger) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.verifier, c.log = v, log
}

// NewCache returns an empty cache without persistence; now is the clock (nil uses time.Now).
func NewCache(now func() time.Time) *Cache {
	if now == nil {
		now = time.Now
	}
	return &Cache{now: now}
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
	next := watermark{generation: s.Generation, issued: issued, set: true}
	if c.path != "" {
		if err := c.saveLocked(next); err != nil {
			return err
		}
	}
	c.mark = next
	c.snap, c.at, c.have = s, issued, true
	c.received = c.now()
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

// RefreshDue reports whether it is time to ask for a new proof: none is held, or the held one is within
// RefreshBefore of going stale. Waiting until it is stale leaves a gap in which every role, membership and
// Mesh decision fails closed.
func (c *Cache) RefreshDue() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.have || c.now().Sub(c.at) > CacheTTL-RefreshBefore
}

// saveLocked writes the whole directory state to the watermark file. The caller holds c.mu.
func (c *Cache) saveLocked(w watermark) error {
	f := watermarkFile{Generation: w.generation, IssuedAt: w.issued.UTC().Format(time.RFC3339Nano)}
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

// Member returns the role IDs of an ACTIVE user. It returns ok false when no fresh snapshot exists or the user is
// absent or not active. Administrator status is IsAdmin, which also binds the chain root.
func (c *Cache) Member(userID string) (roles []string, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.have || c.now().Sub(c.at) > CacheTTL {
		return nil, false
	}
	for _, u := range c.snap.Users {
		if u.ID != userID {
			continue
		}
		if u.Status != "ACTIVE" {
			return nil, false
		}
		return append([]string(nil), u.Roles...), true
	}
	return nil, false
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
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.freshLocked() && c.passkeyBoundLocked(userID, rootKeyID)
}

func (c *Cache) passkeyBoundLocked(userID, rootKeyID string) bool {
	u := c.userLocked(userID)
	root, ok := c.chainRootLocked(userID)
	return rootKeyID != "" && ok && root == rootKeyID && u != nil && u.Status == "ACTIVE" && slices.Contains(u.PasskeyKeyIDs, rootKeyID)
}

// ChainRootCurrent reports whether rootKeyID is userID's current chain root in a fresh snapshot (its chainRoots).
// Everything the directory grants (user grants, roles, administrator status, target anchors) needs it, so it fails
// closed: no fresh snapshot, or a user the snapshot does not list, is a no.
func (c *Cache) ChainRootCurrent(userID, rootKeyID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.freshLocked() || rootKeyID == "" {
		return false
	}
	root, ok := c.chainRootLocked(userID)
	return ok && root == rootKeyID
}

// ChainRootReplaced reports whether the latest verified snapshot, fresh or stale, lists another chain root for
// userID: a chain reset left rootKeyID behind. The owner's own chain is pinned by the signed policy and works without
// the directory; this is the one directory fact that takes it away.
func (c *Cache) ChainRootReplaced(userID, rootKeyID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.have {
		return false
	}
	root, ok := c.chainRootLocked(userID)
	return ok && root != rootKeyID
}

// chainRootLocked returns the current chain root the held snapshot lists for userID. The caller holds c.mu.
func (c *Cache) chainRootLocked(userID string) (string, bool) {
	for _, cr := range c.snap.ChainRoots {
		if cr.UserID == userID {
			return cr.RootKeyID, true
		}
	}
	return "", false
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

// userLocked returns the snapshot's account with that ID, or nil. The caller holds c.mu.
func (c *Cache) userLocked(userID string) *User {
	for i := range c.snap.Users {
		if c.snap.Users[i].ID == userID {
			return &c.snap.Users[i]
		}
	}
	return nil
}

// freshLocked reports whether a snapshot is held and inside CacheTTL. The caller holds c.mu.
func (c *Cache) freshLocked() bool {
	return c.have && c.now().Sub(c.at) <= CacheTTL
}

// adminChainsLocked lists the administrators of the held snapshot, fresh or not, each with the chain root they must
// sign and log in through: an ACTIVE account that Portal flags as administrator, is not automation, and whose current
// chain root (chainRoots) is one of its signing Passkeys. The policy store drops a root it has revoked. The caller
// holds c.mu.
func (c *Cache) adminChainsLocked() []policy.SignerChain {
	if !c.have {
		return nil
	}
	var out []policy.SignerChain
	for _, u := range c.snap.Users {
		if !u.Admin || u.Status != "ACTIVE" || u.Automation {
			continue
		}
		root, ok := c.chainRootLocked(u.ID)
		if !ok || !slices.Contains(u.PasskeyKeyIDs, root) {
			continue
		}
		out = append(out, policy.SignerChain{UserID: u.ID, RootKeyID: root})
	}
	return out
}

// IsAdmin is the one administrator rule (policystore uses it for requesters, lab signers and the principals index):
// in a fresh snapshot, userID is one of the administrators (adminChainsLocked) through exactly rootKeyID.
func (c *Cache) IsAdmin(userID, rootKeyID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.freshLocked() || rootKeyID == "" {
		return false
	}
	return slices.Contains(c.adminChainsLocked(), policy.SignerChain{UserID: userID, RootKeyID: rootKeyID})
}

// AdminChains lists the administrators of a fresh snapshot with the chain each one must log in through, and when the
// list stops being fresh. ok is false without a fresh snapshot, so administrator access fails closed.
func (c *Cache) AdminChains() ([]policy.SignerChain, time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.freshLocked() {
		return nil, time.Time{}, false
	}
	return c.adminChainsLocked(), c.at.Add(CacheTTL), true
}
