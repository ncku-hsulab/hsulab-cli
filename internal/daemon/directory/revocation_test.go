package directory

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Device-key positions are resolved by the directory (policy.Verifier.ResolveRevocations) and persisted in the
// watermark file. Their rule is that a position is only ever lowered.

var (
	revokedKey = policy.KeyIDFor([]byte("revoked device"))
	otherKey   = policy.KeyIDFor([]byte("other device"))
)

// headAt is a canonical head hash for a chain length in these tests.
func headAt(n int) string { return policy.HashBase64URL([]byte{byte(n)}) }

// revocationCache returns a cache, persisted at path when path is not empty. Its verifier is the production one, so
// signed documents are checked the way the daemon checks them.
func revocationCache(t *testing.T, path string) *Cache {
	t.Helper()
	var c *Cache
	var err error
	if path == "" {
		c = NewCache(clock)
	} else if c, err = OpenCache(path, clock); err != nil {
		t.Fatal(err)
	}
	c.SetAdminRoster("", rosterVerifier, nil)
	return c
}

func TestRevocationPositionNeverRaised(t *testing.T) {
	c := revocationCache(t, "")
	if _, err := c.ResolveRevocations(nil, []policy.UnsignedRevocation{{KeyID: revokedKey, ChainSeq: 5, HeadHash: headAt(5)}}, nil); err != nil {
		t.Fatal(err)
	}
	// A later, lower position lowers the recorded one.
	if _, err := c.ResolveRevocations(nil, []policy.UnsignedRevocation{{KeyID: revokedKey, ChainSeq: 3, HeadHash: headAt(3)}}, nil); err != nil {
		t.Fatal(err)
	}
	// A later, higher position (a replayed older response, say) must not raise it.
	set, err := c.ResolveRevocations(nil, []policy.UnsignedRevocation{{KeyID: revokedKey, ChainSeq: 9, HeadHash: headAt(9)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := set.ChainRevoked()[revokedKey]; got.ChainSeq != 3 || got.HeadHash != headAt(3) {
		t.Fatalf("position after a higher unsigned entry = %+v, want chain 3", got)
	}
	if got := c.revs[revokedKey]; got.ChainSeq != 3 {
		t.Fatalf("persisted position = %+v, want chain 3", got)
	}
}

// A document that does not verify is not counted as a signed revocation, but its fallback position still counts as an
// unsigned one: a revocation only removes trust.
func TestForgedSignedRevocationCountsAsUnsigned(t *testing.T) {
	c := revocationCache(t, "")
	doc := policy.KeyRevocation{
		Type: policy.TypeKeyRevocation, UserID: vectorUser, KeyID: revokedKey,
		RevokedAtChainSeq: 1, RevokedAtHeadHash: headAt(1), RosterVersion: 0,
		IssuedAt: policy.NewTimestamp(vectorNow),
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	// Claims a revocation, but no chain proof backs its position and the signature is not the user's.
	forged := policy.Envelope{
		Payload:    policy.EncodeBase64URL(payload),
		Signatures: []policy.Signature{{Type: policy.KeyTypeEd25519, KeyID: otherKey, Signature: policy.EncodeBase64URL(make([]byte, 64))}},
	}
	fallback := policy.UnsignedRevocation{KeyID: revokedKey, ChainSeq: 2, HeadHash: headAt(2)}
	set, err := c.ResolveRevocations([]SignedRevocation{{Envelope: forged, Fallback: fallback}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := set.ChainRevoked()[revokedKey]; got.ChainSeq != 2 {
		t.Fatalf("position = %+v, want the fallback at chain 2", got)
	}
	if c.revs[revokedKey].ChainSeq != 2 {
		t.Fatalf("persisted position = %+v, want chain 2", c.revs[revokedKey])
	}
}

// Portal's snapshot revocations are an input of their own, merged under the same minimum rule. A document in the
// snapshot that does not verify falls back to its position.
func TestSnapshotRevocationsUnionWithRelay(t *testing.T) {
	c := revocationCache(t, "")
	snap := Snapshot{Format: 1, Generation: 1, IssuedAt: vectorNow.Format(time.RFC3339Nano), Revocations: []SnapshotRevocation{
		{KeyID: revokedKey, ChainSeq: 7, HeadHash: headAt(7)},
		{KeyID: otherKey, ChainSeq: 3, HeadHash: headAt(3), Envelope: &policy.Envelope{Payload: "bogus"}},
	}}
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
	// A relay batch lowers one position and cannot drop the snapshot's entries.
	set, err := c.ResolveRevocations(nil, []policy.UnsignedRevocation{{KeyID: revokedKey, ChainSeq: 5, HeadHash: headAt(5)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	revoked := set.ChainRevoked()
	if revoked[revokedKey].ChainSeq != 5 || revoked[otherKey].ChainSeq != 3 {
		t.Fatalf("positions = %+v, want %s at 5 and %s at 3", revoked, revokedKey, otherKey)
	}
	// Without the relay, the snapshot alone still establishes its positions.
	if err := c.Put(Snapshot{Format: 1, Generation: 2, IssuedAt: vectorNow.Format(time.RFC3339Nano)}); err != nil {
		t.Fatal(err)
	}
	set, err = c.ResolveRevocations(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := set.ChainRevoked()[revokedKey]; got.ChainSeq != 5 {
		t.Fatalf("position after a snapshot without revocations = %+v, want the persisted chain 5", got)
	}
}

func TestRevocationPositionsSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "directory.json")
	first := revocationCache(t, path)
	if _, err := first.ResolveRevocations(nil, []policy.UnsignedRevocation{{KeyID: revokedKey, ChainSeq: 4, HeadHash: headAt(4)}}, nil); err != nil {
		t.Fatal(err)
	}
	f := readWatermark(t, path)
	if at, ok := f.Revocations[revokedKey]; !ok || at.ChainSeq != 4 {
		t.Fatalf("persisted revocations = %+v, want %s at chain 4", f.Revocations, revokedKey)
	}

	restarted := revocationCache(t, path)
	// After the restart a higher entry from the relay is still refused, and the restored position is served.
	set, err := restarted.ResolveRevocations(nil, []policy.UnsignedRevocation{{KeyID: revokedKey, ChainSeq: 9, HeadHash: headAt(9)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := set.ChainRevoked()[revokedKey]; got.ChainSeq != 4 {
		t.Fatalf("position after restart = %+v, want chain 4", got)
	}
	// An empty batch still returns the restored position, with no relay input at all.
	set, err = restarted.ResolveRevocations(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := set.ChainRevoked()[revokedKey]; got.ChainSeq != 4 || got.HeadHash != headAt(4) {
		t.Fatalf("restored position = %+v, want chain 4", got)
	}
}

// A persistence failure leaves the held positions as they were: nothing is raised or half applied.
func TestRevocationPersistFailureKeepsPositions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "directory.json")
	c := revocationCache(t, path)
	if _, err := c.ResolveRevocations(nil, []policy.UnsignedRevocation{{KeyID: revokedKey, ChainSeq: 6, HeadHash: headAt(6)}}, nil); err != nil {
		t.Fatal(err)
	}
	// A directory where the state file should be makes the atomic write fail.
	c.path = filepath.Join(path, "blocked", "directory.json")
	if _, err := c.ResolveRevocations(nil, []policy.UnsignedRevocation{{KeyID: revokedKey, ChainSeq: 2, HeadHash: headAt(2)}}, nil); err == nil {
		t.Fatal("persistence failure was not reported")
	}
	if got := c.revs[revokedKey]; got.ChainSeq != 6 {
		t.Fatalf("position after a failed write = %+v, want chain 6", got)
	}
}

// A chain persisted by an earlier run is replayed from the genesis at start, so a stale snapshot shorter than it keeps
// the persisted roster, and the whole accepted chain is on disk.
func TestRosterColdStartKeepsPersistedChain(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	path := filepath.Join(t.TempDir(), "directory.json")
	first, _ := rosterCache(t, g.GenesisHash, path)
	if err := first.Put(rosterSnapshot(1, next.Envelopes, rosterUsers(next.Expect.Admins))); err != nil {
		t.Fatal(err)
	}
	if f := readWatermark(t, path); len(f.RosterChain) != len(next.Envelopes) {
		t.Fatalf("persisted chain has %d versions, want %d", len(f.RosterChain), len(next.Envelopes))
	}

	restarted, buf := rosterCache(t, g.GenesisHash, path)
	if restarted.good == nil || restarted.good.Version != 3 {
		t.Fatalf("persisted chain not resolved at start: %+v", restarted.good)
	}
	// The only snapshot after the restart carries the shorter genesis-only roster.
	users := rosterUsers(append(append([]policy.SignerChain{}, g.Expect.Admins...), next.Expect.Admins...))
	if err := restarted.Put(rosterSnapshot(2, g.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	removed := g.Expect.Admins[1]
	if restarted.IsAdmin(removed.UserID, removed.RootKeyID) {
		t.Fatalf("a stale snapshot restored an older roster; log: %s", buf.String())
	}
	added := next.Expect.Admins[1]
	if !restarted.IsAdmin(added.UserID, added.RootKeyID) {
		t.Fatalf("the persisted roster was not kept; log: %s", buf.String())
	}
	if !containsReason(buf.String(), ReasonRosterRollback) {
		t.Fatalf("stale roster not logged as a rollback: %s", buf.String())
	}
}

// A persisted chain that no longer verifies from the pinned genesis is dropped and logged, not used.
func TestRosterColdStartDropsUnverifiableChain(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	path := filepath.Join(t.TempDir(), "directory.json")
	first, _ := rosterCache(t, g.GenesisHash, path)
	if err := first.Put(rosterSnapshot(1, next.Envelopes, rosterUsers(next.Expect.Admins))); err != nil {
		t.Fatal(err)
	}
	f := readWatermark(t, path)
	f.RosterChain[1] = policy.Envelope{}
	writeWatermark(t, path, f)

	restarted, buf := rosterCache(t, g.GenesisHash, path)
	if restarted.good != nil || restarted.chain != nil {
		t.Fatal("an unverifiable persisted chain was held")
	}
	if !containsReason(buf.String(), ReasonRosterInvalid) {
		t.Fatalf("log %q lacks %s", buf.String(), ReasonRosterInvalid)
	}
}

func containsReason(log, reason string) bool { return strings.Contains(log, reason) }

// When the persisted chain no longer verifies, no administrators are held (fail closed, logged as an error). A source
// then restores them only with a chain that reaches the persisted floor, with the same hash at that version.
func TestRosterFloorFailsClosedUntilSourceReachesIt(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	path := filepath.Join(t.TempDir(), "directory.json")
	first, _ := rosterCache(t, g.GenesisHash, path)
	if err := first.Put(rosterSnapshot(1, next.Envelopes, rosterUsers(next.Expect.Admins))); err != nil {
		t.Fatal(err)
	}
	f := readWatermark(t, path)
	f.RosterChain[1] = policy.Envelope{}
	writeWatermark(t, path, f)

	restarted, buf := rosterCache(t, g.GenesisHash, path)
	if !strings.Contains(buf.String(), "level=ERROR") || !strings.Contains(buf.String(), ReasonRosterInvalid) {
		t.Fatalf("persisted chain refusal not logged as an error: %s", buf.String())
	}
	users := rosterUsers(append(append([]policy.SignerChain{}, g.Expect.Admins...), next.Expect.Admins...))
	// The genesis alone is shorter than the floor (version 3): refused, and no administrator is held.
	if err := restarted.Put(rosterSnapshot(2, g.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if chains, _, ok := restarted.AdminChains(); !ok || len(chains) != 0 {
		t.Fatalf("administrators held below the floor: %+v", chains)
	}
	// A chain that reaches the floor with the same hash restores the roster.
	if err := restarted.Put(rosterSnapshot(3, next.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	added := next.Expect.Admins[1]
	if !restarted.IsAdmin(added.UserID, added.RootKeyID) {
		t.Fatalf("a chain reaching the floor was not accepted; log: %s", buf.String())
	}
}
