package directory

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Device-key revocations count only with a verifying document (H-3). The fixture is hsulab-connect-protocol's
// key-revocation vectors (testdata/vectors/key-revocation.json, v0.16.0), copied to testdata/key-revocation.json.

var vectorNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func clock() time.Time { return vectorNow }

// vectorVerifier is the production verifier for portal.hsulab.net (run.go's Verifier) at the vectors' time.
var vectorVerifier = policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}, Now: clock}

type revocationSet struct {
	Name        string            `json:"name"`
	Revocations []policy.Envelope `json:"revocations"`
	Expect      struct {
		ChainRevoked map[string]policy.RevokedKey `json:"chainRevoked"`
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

func putSnapshot(t *testing.T, c *Cache, snap Snapshot) {
	t.Helper()
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
}

func TestSignedRevocationsLowerWins(t *testing.T) {
	v := loadRevocationVectors(t)
	set := v.set(t, lowerWinsSet)
	c, _ := revocationCache(t, "")
	putSnapshot(t, c, adminSnapshot(v, 1))
	got, err := c.ResolveRevocations(set.Revocations, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range set.Expect.ChainRevoked {
		if g := got[id]; g != want {
			t.Fatalf("position of %s = %+v, want %+v", id, g, want)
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
	got, err := c.ResolveRevocations(set.Revocations, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("administrator revocations counted without a directory administrator: %+v", got)
	}
}

// A self-path revocation by a key that is itself revoked at or before its position does not count.
func TestRevokedSignerDocumentRefused(t *testing.T) {
	v := loadRevocationVectors(t)
	set := v.set(t, signerSet)
	c, _ := revocationCache(t, "")
	putSnapshot(t, c, adminSnapshot(v, 1))
	got, err := c.ResolveRevocations(set.Revocations, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(set.Expect.ChainRevoked) {
		t.Fatalf("revoked = %+v, want %+v", got, set.Expect.ChainRevoked)
	}
	for id, want := range set.Expect.ChainRevoked {
		if got[id] != want {
			t.Fatalf("position of %s = %+v, want %+v", id, got[id], want)
		}
	}
}

// A document that does not verify is not counted and does not hold back a valid one.
func TestForgedSignedRevocationIgnored(t *testing.T) {
	v := loadRevocationVectors(t)
	set := v.set(t, forgedSet)
	c, _ := revocationCache(t, "")
	putSnapshot(t, c, adminSnapshot(v, 1))
	got, err := c.ResolveRevocations(set.Revocations[:1], v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("a forged document revoked a key: %+v", got)
	}
	got, err = c.ResolveRevocations(set.Revocations, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range set.Expect.ChainRevoked {
		if got[id] != want {
			t.Fatalf("position of %s = %+v, want %+v", id, got[id], want)
		}
	}
}

// Unsigned positions from any source are ignored and logged once per distinct entry.
func TestUnsignedRevocationsIgnored(t *testing.T) {
	v := loadRevocationVectors(t)
	set := v.set(t, lowerWinsSet)
	c, log := revocationCache(t, "")
	var key string
	var at policy.RevokedKey
	for key, at = range set.Expect.ChainRevoked {
	}
	snap := adminSnapshot(v, 1)
	snap.Revocations = []SnapshotRevocation{{KeyID: key, ChainSeq: at.ChainSeq, HeadHash: at.HeadHash}}
	putSnapshot(t, c, snap)
	snap.Generation = 2
	putSnapshot(t, c, snap)
	got, err := c.ResolveRevocations(nil, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	if _, revoked := got[key]; revoked {
		t.Fatal("an unsigned snapshot entry revoked the key")
	}
	if n := strings.Count(log.String(), "revocation ignored"); n != 1 {
		t.Fatalf("unsigned entry logged %d times, want once: %s", n, log.String())
	}
}

// A signed document in Portal's snapshot counts, with no relay batch needed.
func TestSnapshotSignedRevocationCounts(t *testing.T) {
	v := loadRevocationVectors(t)
	set := v.set(t, lowerWinsSet)
	c, _ := revocationCache(t, "")
	snap := adminSnapshot(v, 1)
	for i := range set.Revocations {
		snap.Revocations = append(snap.Revocations, SnapshotRevocation{Envelope: &set.Revocations[i]})
	}
	putSnapshot(t, c, snap)
	got, err := c.ResolveRevocations(nil, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range set.Expect.ChainRevoked {
		if got[id] != want {
			t.Fatalf("position of %s = %+v, want %+v", id, got[id], want)
		}
	}
}
