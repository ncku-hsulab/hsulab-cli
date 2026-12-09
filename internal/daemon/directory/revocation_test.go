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

// Device-key revocations count only with a verifying document (H-3). The fixture holds documents from the protocol's
// admin-roster vectors, with the user chain they are verified against.

type revocationVectors struct {
	GenesisHash     string               `json:"genesisHash"`
	GenesisEnvelope policy.Envelope      `json:"genesisEnvelope"`
	RosterChain     []policy.Envelope    `json:"rosterChain"`
	UserPins        []policy.SignerChain `json:"userPins"`
	SelfRevocation  policy.Envelope      `json:"selfRevocation"`
	HigherDocument  policy.Envelope      `json:"higherDocument"`
	// EarlierVersionDocument is an administrator revocation that names roster version 2 while version 3 is current.
	EarlierVersionDocument policy.Envelope              `json:"earlierVersionDocument"`
	TwoDocuments           []policy.Envelope            `json:"twoDocuments"`
	Expect                 map[string]policy.RevokedKey `json:"twoDocumentsExpect"`
}

func loadRevocationVectors(t *testing.T) revocationVectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "revocation-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v revocationVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// revocationKey is the device key the self-path vector revokes.
func (v revocationVectors) revocationKey(t *testing.T) string {
	t.Helper()
	for id := range v.Expect {
		return id
	}
	t.Fatal("no expected revocation in the fixture")
	return ""
}

// slogTo returns a text logger writing to b.
func slogTo(b *strings.Builder) *slog.Logger { return slog.New(slog.NewTextHandler(b, nil)) }

// revocationCache returns a cache with the vectors' roster in force (every version, so the administrator path can name
// any of them), persisted at path when path is not empty. Its verifier is the production one, so documents are checked
// the way the daemon checks them.
func revocationCache(t *testing.T, path string) (*Cache, *strings.Builder) {
	t.Helper()
	v := loadRevocationVectors(t)
	var c *Cache
	var err error
	if path == "" {
		c = NewCache(clock)
	} else if c, err = OpenCache(path, clock); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	c.SetAdminRoster(v.GenesisHash, rosterVerifier, slogTo(&log))
	var versions [][]byte
	for _, env := range v.RosterChain {
		raw, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		versions = append(versions, raw)
	}
	if err := c.SetRelayRoster(versions); err != nil {
		t.Fatal(err)
	}
	return c, &log
}

func TestSignedRevocationsLowerWins(t *testing.T) {
	v := loadRevocationVectors(t)
	c, _ := revocationCache(t, "")
	got, err := c.ResolveRevocations(v.TwoDocuments, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range v.Expect {
		if g := got[id]; g != want {
			t.Fatalf("position of %s = %+v, want %+v", id, g, want)
		}
	}
}

// A later batch cannot raise a position: the self-path document at a higher position leaves the lower one standing.
func TestRevocationPositionNeverRaised(t *testing.T) {
	v := loadRevocationVectors(t)
	key := v.revocationKey(t)
	c, _ := revocationCache(t, "")
	if _, err := c.ResolveRevocations(v.TwoDocuments, v.UserPins); err != nil {
		t.Fatal(err)
	}
	low := v.Expect[key]
	got, err := c.ResolveRevocations([]policy.Envelope{v.HigherDocument}, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	if got[key] != low {
		t.Fatalf("a later, higher document raised the position to %+v, want %+v", got[key], low)
	}
}

// Unsigned positions from any source are ignored and logged once per distinct entry.
func TestUnsignedRevocationsIgnored(t *testing.T) {
	v := loadRevocationVectors(t)
	key := v.revocationKey(t)
	c, log := revocationCache(t, "")
	entry := SnapshotRevocation{KeyID: key, ChainSeq: 2, HeadHash: v.Expect[key].HeadHash}
	snap := Snapshot{Format: 1, Generation: 1, IssuedAt: vectorNow.Format(time.RFC3339Nano), Revocations: []SnapshotRevocation{entry}}
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
	snap.Generation = 2
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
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
	key := v.revocationKey(t)
	c, _ := revocationCache(t, "")
	snap := Snapshot{Format: 1, Generation: 1, IssuedAt: vectorNow.Format(time.RFC3339Nano), Revocations: []SnapshotRevocation{
		{KeyID: key, Envelope: &v.TwoDocuments[0]},
	}}
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
	got, err := c.ResolveRevocations(nil, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got[key]; !ok {
		t.Fatal("a signed document in the snapshot did not revoke the key")
	}
}

// A document that does not verify is not counted and not persisted.
func TestForgedSignedRevocationIgnored(t *testing.T) {
	v := loadRevocationVectors(t)
	key := v.revocationKey(t)
	forged := v.SelfRevocation
	forged.Signatures = append([]policy.Signature(nil), forged.Signatures...)
	forged.Signatures[0].Signature = policy.EncodeBase64URL(make([]byte, 64))
	c, _ := revocationCache(t, "")
	got, err := c.ResolveRevocations([]policy.Envelope{forged}, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	if _, revoked := got[key]; revoked {
		t.Fatal("a forged document revoked the key")
	}
	if _, persisted := c.revs[key]; persisted {
		t.Fatal("a forged document was persisted")
	}
}

func TestRevocationPositionsSurviveRestart(t *testing.T) {
	v := loadRevocationVectors(t)
	key := v.revocationKey(t)
	path := filepath.Join(t.TempDir(), "directory.json")
	first, _ := revocationCache(t, path)
	if _, err := first.ResolveRevocations(v.TwoDocuments, v.UserPins); err != nil {
		t.Fatal(err)
	}
	if at, ok := readWatermark(t, path).Revocations[key]; !ok || at != v.Expect[key] {
		t.Fatalf("persisted revocations = %+v, want %+v", readWatermark(t, path).Revocations, v.Expect[key])
	}
	restarted, _ := revocationCache(t, path)
	got, err := restarted.ResolveRevocations(nil, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	if got[key] != v.Expect[key] {
		t.Fatalf("restored position = %+v, want %+v", got[key], v.Expect[key])
	}
}

// The administrator path checks a document against the administrators of the version it names. With the chain held, a
// document naming an earlier version counts; with only the genesis held, the version is unknown and it does not.
func TestRevocationNamingEarlierRosterVersionUsesHistory(t *testing.T) {
	v := loadRevocationVectors(t)
	c, _ := revocationCache(t, "")
	got, err := c.ResolveRevocations([]policy.Envelope{v.EarlierVersionDocument}, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("an administrator revocation of an earlier roster version was not counted with the chain held")
	}
	genesisOnly := NewCache(clock)
	genesisOnly.SetAdminRoster(v.GenesisHash, rosterVerifier, slogTo(&strings.Builder{}))
	raw, err := json.Marshal(v.RosterChain[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := genesisOnly.SetRelayRoster([][]byte{raw}); err != nil {
		t.Fatal(err)
	}
	got, err = genesisOnly.ResolveRevocations([]policy.Envelope{v.EarlierVersionDocument}, v.UserPins)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("a document naming version 2 counted with only version 1 held: %+v", got)
	}
}

// A persistence failure leaves the held positions as they were.
func TestRevocationPersistFailureKeepsPositions(t *testing.T) {
	v := loadRevocationVectors(t)
	key := v.revocationKey(t)
	path := filepath.Join(t.TempDir(), "directory.json")
	c, _ := revocationCache(t, path)
	if _, err := c.ResolveRevocations(v.TwoDocuments, v.UserPins); err != nil {
		t.Fatal(err)
	}
	before := c.revs[key]
	// A regular file where the state directory should be makes the atomic write fail.
	c.path = filepath.Join(path, "blocked", "directory.json")
	if _, err := c.ResolveRevocations([]policy.Envelope{v.HigherDocument}, v.UserPins); err == nil {
		t.Fatal("persistence failure was not reported")
	}
	if c.revs[key] != before {
		t.Fatalf("position after a failed write = %+v, want %+v", c.revs[key], before)
	}
}

// Two verified heads at one chain length are a conflict. The key is then refused from that length on every head.
func TestConflictsAtOneChainLengthAreRestrictive(t *testing.T) {
	cands := map[string]map[uint64]map[string]bool{
		"k1": {3: {"aaa": true, "bbb": true}},
		"k2": {3: {"aaa": true}, 5: {"aaa": true, "ccc": true}},
		"k3": {4: {"aaa": true}},
	}
	got := conflictsIn(cands)
	if len(got) != 2 || got["k1"] != 3 || got["k2"] != 5 {
		t.Fatalf("conflicts = %+v, want k1 at 3 and k2 at 5", got)
	}
	base := map[string]policy.RevokedKey{
		"k1": {ChainSeq: 3, HeadHash: "aaa"},
		"k2": {ChainSeq: 2, HeadHash: "aaa"},
	}
	final := applyConflicts(base, got)
	if final["k1"].ChainSeq != 3 || final["k1"].HeadHash != ConflictHead {
		t.Fatalf("k1 = %+v, want the conflict head at 3", final["k1"])
	}
	if final["k2"] != base["k2"] {
		t.Fatalf("k2 = %+v: a conflict later than the base position must not replace it", final["k2"])
	}
}
