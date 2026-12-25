package directory

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Device-key revocations count only with a verifying document (H-3). The fixture is hsulab-connect-protocol's
// key-revocation vectors (testdata/vectors/key-revocation.json, v0.22.1), copied to testdata/key-revocation.json.

var vectorNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func clock() time.Time { return vectorNow }

// vectorVerifier is the production verifier for portal.hsulab.net (run.go's Verifier) at the vectors' time.
var vectorVerifier = policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}, Now: clock}

type revocationSet struct {
	Name        string            `json:"name"`
	Revocations []policy.Envelope `json:"revocations"`
	Expect      struct {
		ChainRevoked policy.Revocations `json:"chainRevoked"`
	} `json:"expect"`
}

type revocationVectors struct {
	UserPins []policy.SignerChain `json:"userPins"`
	Sets     []revocationSet      `json:"revocationSets"`
}

func loadRevocationVectors(t *testing.T) revocationVectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "key-revocation.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v revocationVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// set returns the revocation set whose name starts with prefix.
func (v revocationVectors) set(t *testing.T, prefix string) revocationSet {
	t.Helper()
	for _, s := range v.Sets {
		if strings.HasPrefix(s.Name, prefix) {
			return s
		}
	}
	t.Fatalf("no revocation set %q", prefix)
	return revocationSet{}
}

const (
	lowerWinsSet = "accepted: two administrator documents for one key"
	signerSet    = "rejected: a self-revocation by a key that was revoked"
	forgedSet    = "accepted: a forged document does not hold back a valid one"
)

// slogTo returns a text logger writing to b.
func slogTo(b *strings.Builder) *slog.Logger { return slog.New(slog.NewTextHandler(b, nil)) }

// adminSnapshot lists both vector users as ACTIVE administrators, each through the chain root the vectors pin.
func adminSnapshot(v revocationVectors, gen uint64) Snapshot {
	snap := Snapshot{Format: 1, Generation: gen, IssuedAt: vectorNow.Format(time.RFC3339Nano)}
	for _, p := range v.UserPins {
		snap.Users = append(snap.Users, User{ID: p.UserID, Username: "admin", Status: "ACTIVE", Admin: true, PasskeyKeyIDs: []string{p.RootKeyID}})
		snap.ChainRoots = append(snap.ChainRoots, ChainRoot{UserID: p.UserID, RootKeyID: p.RootKeyID, Generation: 1})
	}
	return snap
}

// revocationCache returns a cache with the vectors' administrators in a held snapshot, persisted at path when path is
// not empty. Its verifier is the production one, so documents are checked the way the daemon checks them.
func revocationCache(t *testing.T, path string) (*Cache, *strings.Builder) {
	t.Helper()
	var c *Cache
	var err error
	if path == "" {
		c = NewCache(clock)
	} else if c, err = OpenCache(path, clock); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	c.SetVerifier(vectorVerifier, slogTo(&log))
	return c, &log
}

// revoked returns the positions the vector expects.
func (s revocationSet) revoked() map[memberKey]policy.RevokedKey {
	out := map[memberKey]policy.RevokedKey{}
	for user, keys := range s.Expect.ChainRevoked {
		for id, at := range keys {
			out[memberKey{user, id}] = at
		}
	}
	return out
}

func putSnapshot(t *testing.T, c *Cache, snap Snapshot) {
	t.Helper()
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
}

// memberKey is one key of one member.
type memberKey struct{ userID, keyID string }

// positions returns the position each document names, as a list per key of a member.
func positions(docs []policy.KeyRevocation) map[memberKey][]policy.RevokedKey {
	out := map[memberKey][]policy.RevokedKey{}
	for _, d := range docs {
		k := memberKey{d.UserID, d.KeyID}
		out[k] = append(out[k], policy.RevokedKey{ChainSeq: d.RevokedAtChainSeq, HeadHash: d.RevokedAtHeadHash})
	}
	return out
}

// Every verified document is returned, two for one key included; the policy store keeps the lower one.
func TestVerifiedRevocationsAllReturned(t *testing.T) {
	v := loadRevocationVectors(t)
	set := v.set(t, lowerWinsSet)
	c, _ := revocationCache(t, "")
	putSnapshot(t, c, adminSnapshot(v, 1))
	got := positions(c.VerifyRevocations(set.Revocations, v.UserPins, nil))
	for id, want := range set.revoked() {
		if len(got[id]) != 2 || !slices.Contains(got[id], want) {
			t.Fatalf("positions of %s = %+v, want both documents with %+v", id, got[id], want)
		}
	}
}

// The administrator path needs the signer to be an administrator in the held snapshot.
func TestAdminRevocationNeedsDirectoryAdministrator(t *testing.T) {
	v := loadRevocationVectors(t)
	set := v.set(t, lowerWinsSet)
	c, _ := revocationCache(t, "")
	snap := adminSnapshot(v, 1)
	for i := range snap.Users {
		snap.Users[i].Admin = false
	}
	putSnapshot(t, c, snap)
	if got := c.VerifyRevocations(set.Revocations, v.UserPins, nil); len(got) != 0 {
		t.Fatalf("administrator revocations counted without a directory administrator: %+v", got)
	}
	// Without any snapshot there are no administrators either.
	empty, _ := revocationCache(t, "")
	if got := empty.VerifyRevocations(set.Revocations, v.UserPins, nil); len(got) != 0 {
		t.Fatalf("administrator revocations counted without a snapshot: %+v", got)
	}
}

// A self-path revocation by a key that is itself revoked at or before its position does not count, whether the
// signer's revocation comes in the same batch or from the daemon's table.
func TestRevokedSignerDocumentRefused(t *testing.T) {
	v := loadRevocationVectors(t)
	set := v.set(t, signerSet)
	c, _ := revocationCache(t, "")
	putSnapshot(t, c, adminSnapshot(v, 1))
	got := positions(c.VerifyRevocations(set.Revocations, v.UserPins, nil))
	if len(got) != len(set.revoked()) {
		t.Fatalf("revoked = %+v, want %+v", got, set.Expect.ChainRevoked)
	}
	for id, want := range set.revoked() {
		if len(got[id]) != 1 || got[id][0] != want {
			t.Fatalf("position of %s = %+v, want %+v", id, got[id], want)
		}
	}
	held := set.Expect.ChainRevoked
	if got := c.VerifyRevocations(set.Revocations[1:], v.UserPins, held); len(got) != 0 {
		t.Fatalf("a document by a key the table revokes counted: %+v", got)
	}
}

// A document that does not verify is not counted, is logged once and does not hold back a valid one.
func TestForgedSignedRevocationIgnored(t *testing.T) {
	v := loadRevocationVectors(t)
	set := v.set(t, forgedSet)
	c, log := revocationCache(t, "")
	putSnapshot(t, c, adminSnapshot(v, 1))
	if got := c.VerifyRevocations(set.Revocations[:1], v.UserPins, nil); len(got) != 0 {
		t.Fatalf("a forged document revoked a key: %+v", got)
	}
	got := positions(c.VerifyRevocations(set.Revocations, v.UserPins, nil))
	for id, want := range set.revoked() {
		if len(got[id]) != 1 || got[id][0] != want {
			t.Fatalf("position of %s = %+v, want %+v", id, got[id], want)
		}
	}
	if n := strings.Count(log.String(), "key revocation not counted"); n != 1 {
		t.Fatalf("the forged document was logged %d times, want once: %s", n, log.String())
	}
}

// Unsigned positions from any source are ignored and logged once per distinct entry.
func TestUnsignedRevocationsIgnored(t *testing.T) {
	v := loadRevocationVectors(t)
	set := v.set(t, lowerWinsSet)
	c, log := revocationCache(t, "")
	var key memberKey
	var at policy.RevokedKey
	for key, at = range set.revoked() {
	}
	snap := adminSnapshot(v, 1)
	snap.Revocations = []SnapshotRevocation{{KeyID: key.keyID, ChainSeq: at.ChainSeq, HeadHash: at.HeadHash}}
	putSnapshot(t, c, snap)
	snap.Generation = 2
	putSnapshot(t, c, snap)
	if got := c.VerifyRevocations(nil, v.UserPins, nil); len(got) != 0 {
		t.Fatalf("an unsigned snapshot entry revoked a key: %+v", got)
	}
	if n := strings.Count(log.String(), "revocation ignored"); n != 1 {
		t.Fatalf("unsigned entry logged %d times, want once: %s", n, log.String())
	}
}

// A signed document in Portal's snapshot counts, with no relay batch needed.
func TestSnapshotSignedRevocationCounts(t *testing.T) {
	v := loadRevocationVectors(t)
	set := v.set(t, forgedSet)
	c, _ := revocationCache(t, "")
	snap := adminSnapshot(v, 1)
	snap.Revocations = []SnapshotRevocation{{Envelope: &set.Revocations[1]}}
	putSnapshot(t, c, snap)
	got := positions(c.VerifyRevocations(nil, v.UserPins, nil))
	for id, want := range set.revoked() {
		if len(got[id]) != 1 || got[id][0] != want {
			t.Fatalf("position of %s = %+v, want %+v", id, got[id], want)
		}
	}
}
