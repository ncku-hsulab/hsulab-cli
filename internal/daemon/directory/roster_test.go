package directory

import (
	"bytes"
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

// The roster fixtures are a subset of hsulab-connect-protocol's admin-roster vectors (testdata/vectors/admin-roster.json,
// v0.12.0), in testdata/admin-roster-vectors.json. Their signatures verify at vectorNow with the production RP ID.
var vectorNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

const vectorUser = "7f000000-0000-4000-8000-000000000001"

type rosterVector struct {
	Name        string            `json:"name"`
	GenesisHash string            `json:"genesisHash"`
	Envelopes   []policy.Envelope `json:"envelopes"`
	Expect      struct {
		Accept   bool                 `json:"accept"`
		Reject   string               `json:"reject"`
		Version  uint64               `json:"version"`
		HeadHash string               `json:"headHash"`
		Admins   []policy.SignerChain `json:"admins"`
	} `json:"expect"`
}

// vectorCase returns the fixture case with that name.
func vectorCase(t *testing.T, name string) rosterVector {
	t.Helper()
	var file struct {
		Cases []rosterVector `json:"cases"`
	}
	data, err := os.ReadFile(filepath.Join("testdata", "admin-roster-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	for _, c := range file.Cases {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no vector %q", name)
	return rosterVector{}
}

const (
	genesisCase = "accepted: the genesis alone"
	changedCase = "accepted: three administrators, two distinct users sign version 3"
	// revokedPasskeyCase is valid from the genesis too; its version 2 differs from changedCase's version 2.
	revokedPasskeyCase = "accepted: version 2 revokes a passkey, and version 3 signed by two users carries the entry on"
	invalidCase        = "rejected: version 3 directly after the genesis"
)

// rosterVerifier is the production verifier for portal.hsulab.net (run.go's Verifier).
var rosterVerifier = policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}, Now: clock}

// rosterUsers lists the administrators of a roster as ACTIVE accounts, plus one ordinary member.
func rosterUsers(admins []policy.SignerChain) []User {
	var users []User
	for _, a := range admins {
		users = append(users, User{ID: a.UserID, Username: "admin", Status: "ACTIVE", Admin: true, PasskeyKeyIDs: []string{a.RootKeyID}})
	}
	return append(users, User{ID: vectorUser, Username: "member", Status: "ACTIVE", PasskeyKeyIDs: []string{"sha256:member"}})
}

// rosterSnapshot is a snapshot at vectorNow carrying roster envs and users.
func rosterSnapshot(gen uint64, envs []policy.Envelope, users []User) Snapshot {
	return Snapshot{Format: 1, Generation: gen, IssuedAt: vectorNow.Format(time.RFC3339Nano), Users: users, AdminRoster: envs}
}

func clock() time.Time { return vectorNow }

// rosterCache returns a cache with the roster pinned to genesis, persisted at path when path is not empty, and the
// log lines it writes.
func rosterCache(t *testing.T, genesis, path string) (*Cache, *bytes.Buffer) {
	t.Helper()
	var c *Cache
	var err error
	if path == "" {
		c = NewCache(clock)
	} else {
		c, err = OpenCache(path, clock)
		if err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	c.SetAdminRoster(genesis, rosterVerifier, slog.New(slog.NewTextHandler(&buf, nil)))
	return c, &buf
}

func TestRosterGenesisGivesAdministrators(t *testing.T) {
	v := vectorCase(t, genesisCase)
	c, _ := rosterCache(t, v.GenesisHash, "")
	if err := c.Put(rosterSnapshot(1, v.Envelopes, rosterUsers(v.Expect.Admins))); err != nil {
		t.Fatal(err)
	}
	chains, _, ok := c.AdminChains()
	if !ok || !slices.Equal(chains, v.Expect.Admins) {
		t.Fatalf("admins %+v (ok %v), want %+v", chains, ok, v.Expect.Admins)
	}
	a := v.Expect.Admins[0]
	if !c.IsAdmin(a.UserID, a.RootKeyID) {
		t.Fatal("roster administrator refused through its own chain")
	}
	if c.IsAdmin(a.UserID, "sha256:someone-elses-root") {
		t.Fatal("administrator accepted through a chain root the roster does not name")
	}
	if c.IsAdmin(vectorUser, "sha256:member") {
		t.Fatal("ordinary member became an administrator")
	}
	if _, admin, _ := c.Member(a.UserID); admin {
		t.Fatal("the directory flag still grants administrator status with a roster in force")
	}
}

// An administrator the newer roster removes loses the rule; one it adds gains it.
func TestRosterChangeAddsAndRemovesAdministrators(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	c, _ := rosterCache(t, g.GenesisHash, "")
	if err := c.Put(rosterSnapshot(1, g.Envelopes, rosterUsers(append(g.Expect.Admins, next.Expect.Admins...)))); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(rosterSnapshot(2, next.Envelopes, rosterUsers(append(g.Expect.Admins, next.Expect.Admins...)))); err != nil {
		t.Fatal(err)
	}
	chains, _, _ := c.AdminChains()
	if !slices.Equal(chains, next.Expect.Admins) {
		t.Fatalf("admins after the change %+v, want %+v", chains, next.Expect.Admins)
	}
	removed := g.Expect.Admins[1]
	if c.IsAdmin(removed.UserID, removed.RootKeyID) {
		t.Fatal("administrator removed by the roster still has the rule")
	}
	added := next.Expect.Admins[1]
	if !c.IsAdmin(added.UserID, added.RootKeyID) {
		t.Fatal("administrator added by the roster is refused")
	}
}

// An administrator needs an ACTIVE, non-automation account in the same fresh snapshot.
func TestRosterAdministratorMustBeActiveAndNotAutomation(t *testing.T) {
	v := vectorCase(t, genesisCase)
	a := v.Expect.Admins[0]
	for name, mod := range map[string]func(*User){
		"disabled":   func(u *User) { u.Status = "DISABLED" },
		"automation": func(u *User) { u.Automation = true },
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := rosterCache(t, v.GenesisHash, "")
			users := rosterUsers(v.Expect.Admins)
			for i := range users {
				if users[i].ID == a.UserID {
					mod(&users[i])
				}
			}
			if err := c.Put(rosterSnapshot(1, v.Envelopes, users)); err != nil {
				t.Fatal(err)
			}
			if c.IsAdmin(a.UserID, a.RootKeyID) {
				t.Fatalf("%s administrator kept the rule", name)
			}
		})
	}
}

// The highest roster accepted is kept on disk. A later snapshot whose roster is shorter is refused for
// administrator purposes, and the last good state stays in force.
func TestRosterRollbackRefusedAndLastGoodKept(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	path := filepath.Join(t.TempDir(), "directory.json")
	c, buf := rosterCache(t, g.GenesisHash, path)
	users := rosterUsers(append(append([]policy.SignerChain{}, g.Expect.Admins...), next.Expect.Admins...))
	if err := c.Put(rosterSnapshot(1, g.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(rosterSnapshot(2, next.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	// Replay the genesis-only roster in a newer snapshot: shorter than the accepted version 3.
	if err := c.Put(rosterSnapshot(3, g.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	// The roster rollback is refused, so the version-3 administrators keep the rule.
	added := next.Expect.Admins[1]
	if !c.IsAdmin(added.UserID, added.RootKeyID) {
		t.Fatal("rollback to an older roster removed the last good administrators")
	}
	if !strings.Contains(buf.String(), ReasonRosterRollback) {
		t.Fatalf("log %q lacks %s", buf.String(), ReasonRosterRollback)
	}
	f := readWatermark(t, path)
	if f.Roster == nil || f.Roster.Version != 3 {
		t.Fatalf("watermark roster = %+v, want version 3", f.Roster)
	}
}

// A roster whose envelope at the highest accepted version hashes differently is a rollback too, even when it is as long.
func TestRosterForkAtWatermarkRefused(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	path := filepath.Join(t.TempDir(), "directory.json")
	// A watermark that recorded version 1 under a different hash (a different roster).
	writeWatermark(t, path, watermarkFile{
		Generation: 1, IssuedAt: vectorNow.Add(-time.Minute).Format(time.RFC3339Nano),
		Roster: &rosterFile{Version: 1, Hash: "forged-hash", IssuedAt: policy.NewTimestamp(vectorNow)},
	})
	c, buf := rosterCache(t, g.GenesisHash, path)
	users := rosterUsers(next.Expect.Admins)
	if err := c.Put(rosterSnapshot(2, next.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if c.IsAdmin(next.Expect.Admins[0].UserID, next.Expect.Admins[0].RootKeyID) {
		t.Fatal("a roster that forks from the accepted version was used")
	}
	// The forged version 1 is not the genesis-rooted one, and the copy verifies from the genesis: an equivocation.
	if !strings.Contains(buf.String(), ReasonRosterConflict) {
		t.Fatalf("log %q lacks %s", buf.String(), ReasonRosterConflict)
	}
}

// A roster that fails to verify keeps the last good state. The snapshot itself still counts for names and roles.
func TestRosterInvalidKeepsLastGood(t *testing.T) {
	g, bad := vectorCase(t, genesisCase), vectorCase(t, invalidCase)
	c, buf := rosterCache(t, g.GenesisHash, "")
	users := rosterUsers(g.Expect.Admins)
	if err := c.Put(rosterSnapshot(1, g.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(rosterSnapshot(2, bad.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	a := g.Expect.Admins[0]
	if !c.IsAdmin(a.UserID, a.RootKeyID) {
		t.Fatal("an invalid roster replaced the last good administrators")
	}
	if !strings.Contains(buf.String(), ReasonRosterInvalid) {
		t.Fatalf("log %q lacks %s", buf.String(), ReasonRosterInvalid)
	}
	if name, ok := c.Username(a.UserID); !ok || name == "" {
		t.Fatal("the snapshot stopped serving account names")
	}
}

// With a genesis pinned and no roster ever accepted, there are no administrators, and the reason is logged.
func TestRosterMissingFailsClosed(t *testing.T) {
	g := vectorCase(t, genesisCase)
	c, buf := rosterCache(t, g.GenesisHash, "")
	users := rosterUsers(g.Expect.Admins)
	// The directory flag is set for these accounts, but with a roster in force it grants nothing.
	if err := c.Put(rosterSnapshot(1, nil, users)); err != nil {
		t.Fatal(err)
	}
	if chains, _, ok := c.AdminChains(); !ok || len(chains) != 0 {
		t.Fatalf("admins without any roster: %+v (ok %v)", chains, ok)
	}
	a := g.Expect.Admins[0]
	if c.IsAdmin(a.UserID, a.RootKeyID) {
		t.Fatal("administrator granted with no roster accepted")
	}
	if !strings.Contains(buf.String(), ReasonRosterMissing) {
		t.Fatalf("log %q lacks %s", buf.String(), ReasonRosterMissing)
	}
}

// The accepted version and its hash survive a restart (the watermark file), so a restarted daemon still refuses a
// shorter roster.
func TestRosterWatermarkPersistsAcrossRestart(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	path := filepath.Join(t.TempDir(), "directory.json")
	c, _ := rosterCache(t, g.GenesisHash, path)
	if err := c.Put(rosterSnapshot(1, next.Envelopes, rosterUsers(next.Expect.Admins))); err != nil {
		t.Fatal(err)
	}
	f := readWatermark(t, path)
	if f.Roster == nil || f.Roster.Version != 3 || f.Roster.Hash != next.Expect.HeadHash {
		t.Fatalf("watermark roster = %+v, want version 3 hash %s", f.Roster, next.Expect.HeadHash)
	}
	if len(f.Roster.Admins) != len(next.Expect.Admins) || f.Roster.Admins[1] != next.Expect.Admins[1] {
		t.Fatalf("watermark admins = %+v, want %+v", f.Roster.Admins, next.Expect.Admins)
	}
	restarted, _ := rosterCache(t, g.GenesisHash, path)
	if err := restarted.Put(rosterSnapshot(2, g.Envelopes, rosterUsers(g.Expect.Admins))); err != nil {
		t.Fatal(err)
	}
	// Without the restart record the shorter roster would have been taken; the old administrator must not return.
	removed := g.Expect.Admins[1]
	if restarted.IsAdmin(removed.UserID, removed.RootKeyID) {
		t.Fatal("restart lost the highest accepted roster")
	}
}

// With no genesis pinned, the legacy rule applies unchanged: the directory flag for an ACTIVE user through a bound
// Passkey, and a roster in the snapshot is ignored.
func TestEmptyGenesisKeepsLegacyRule(t *testing.T) {
	v := vectorCase(t, genesisCase)
	c, _ := rosterCache(t, "", "")
	users := []User{
		{ID: "11111111-1111-4111-8111-111111111111", Status: "ACTIVE", Admin: true, PasskeyKeyIDs: []string{"sha256:bound"}},
		{ID: "22222222-2222-4222-8222-222222222222", Status: "ACTIVE", Admin: true, PasskeyKeyIDs: []string{"sha256:bound"}},
	}
	if err := c.Put(rosterSnapshot(1, v.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if !c.IsAdmin("11111111-1111-4111-8111-111111111111", "sha256:bound") {
		t.Fatal("legacy administrator refused through a bound Passkey")
	}
	if c.IsAdmin("11111111-1111-4111-8111-111111111111", "sha256:unbound") {
		t.Fatal("legacy administrator accepted through an unbound root")
	}
	chains, _, ok := c.AdminChains()
	if !ok || len(chains) != 2 || chains[0].RootKeyID != "" {
		t.Fatalf("legacy chains = %+v (ok %v)", chains, ok)
	}
	if _, admin, ok := c.Member("11111111-1111-4111-8111-111111111111"); !ok || !admin {
		t.Fatal("legacy Member lost the directory flag")
	}
}

func readWatermark(t *testing.T, path string) watermarkFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f watermarkFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func writeWatermark(t *testing.T, path string, f watermarkFile) {
	t.Helper()
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// After a restart the held roster is restored from the state file, so the genesis is not replayed: a snapshot whose
// first envelope is no longer the genesis still keeps the administrators of the restored version.
func TestRosterRestartRestoresWithoutGenesisReplay(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	path := filepath.Join(t.TempDir(), "directory.json")
	c, _ := rosterCache(t, g.GenesisHash, path)
	if err := c.Put(rosterSnapshot(1, next.Envelopes, rosterUsers(next.Expect.Admins))); err != nil {
		t.Fatal(err)
	}
	restarted, buf := rosterCache(t, g.GenesisHash, path)
	garbled := append([]policy.Envelope{{}}, next.Envelopes[1:]...)
	if err := restarted.Put(rosterSnapshot(2, garbled, rosterUsers(next.Expect.Admins))); err != nil {
		t.Fatal(err)
	}
	added := next.Expect.Admins[1]
	if !restarted.IsAdmin(added.UserID, added.RootKeyID) {
		t.Fatalf("restored administrators were lost; log: %s", buf.String())
	}
	if strings.Contains(buf.String(), ReasonRosterInvalid) {
		t.Fatalf("genesis was replayed after restart; log: %s", buf.String())
	}
}

// After a restart that holds only the genesis, a later snapshot is checked from that state: its versions after the
// held one are accepted in order, and the administrators they add take effect.
func TestRosterRestartExtendsHeldStateWithLaterVersions(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	path := filepath.Join(t.TempDir(), "directory.json")
	users := rosterUsers(append(append([]policy.SignerChain{}, g.Expect.Admins...), next.Expect.Admins...))
	c, _ := rosterCache(t, g.GenesisHash, path)
	if err := c.Put(rosterSnapshot(1, g.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	restarted, buf := rosterCache(t, g.GenesisHash, path)
	if err := restarted.Put(rosterSnapshot(2, next.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	added := next.Expect.Admins[1]
	if !restarted.IsAdmin(added.UserID, added.RootKeyID) {
		t.Fatalf("later roster versions were not applied; log: %s", buf.String())
	}
	if f := readWatermark(t, path); f.Roster == nil || f.Roster.Version != 3 {
		t.Fatalf("persisted roster = %+v, want version 3", f.Roster)
	}
}

// The roster names the chain root of an administrator. In the fresh snapshot that root must still be one of the
// user's Passkeys; otherwise the user is not an administrator and is left out of the index entries.
func TestRosterAdministratorRootMustStillBePasskey(t *testing.T) {
	v := vectorCase(t, genesisCase)
	a := v.Expect.Admins[0]
	c, _ := rosterCache(t, v.GenesisHash, "")
	users := rosterUsers(v.Expect.Admins)
	for i := range users {
		if users[i].ID == a.UserID {
			users[i].PasskeyKeyIDs = []string{"sha256:some-other-passkey"}
		}
	}
	if err := c.Put(rosterSnapshot(1, v.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if c.IsAdmin(a.UserID, a.RootKeyID) {
		t.Fatal("administrator whose chain root is no longer a Passkey kept the rule")
	}
	chains, _, ok := c.AdminChains()
	if !ok {
		t.Fatal("no fresh admin list")
	}
	for _, sc := range chains {
		if sc.UserID == a.UserID {
			t.Fatalf("administrator without its chain root listed: %+v", sc)
		}
	}
}

// relayVersions encodes roster envelopes the way the relay sends them: each version's envelope JSON.
func relayVersions(t *testing.T, envs []policy.Envelope) [][]byte {
	t.Helper()
	var out [][]byte
	for _, e := range envs {
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, raw)
	}
	return out
}

// A snapshot without a roster still gets the administrators from the relay's copy, which verifies from the genesis.
func TestRosterRelayCopyUsedWhenSnapshotHasNone(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	c, _ := rosterCache(t, g.GenesisHash, "")
	if err := c.SetRelayRoster(relayVersions(t, next.Envelopes)); err != nil {
		t.Fatal(err)
	}
	users := rosterUsers(append(append([]policy.SignerChain{}, g.Expect.Admins...), next.Expect.Admins...))
	if err := c.Put(rosterSnapshot(1, nil, users)); err != nil {
		t.Fatal(err)
	}
	added := next.Expect.Admins[1]
	if !c.IsAdmin(added.UserID, added.RootKeyID) {
		t.Fatal("relay copy of the roster was not used")
	}
}

// A relay copy that arrives after the snapshot is verified and held at once, without waiting for the next snapshot.
func TestRosterRelayCopyAppliedWhenItArrives(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	c, _ := rosterCache(t, g.GenesisHash, "")
	users := rosterUsers(append(append([]policy.SignerChain{}, g.Expect.Admins...), next.Expect.Admins...))
	if err := c.Put(rosterSnapshot(1, g.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if err := c.SetRelayRoster(relayVersions(t, next.Envelopes)); err != nil {
		t.Fatal(err)
	}
	added := next.Expect.Admins[1]
	if !c.IsAdmin(added.UserID, added.RootKeyID) {
		t.Fatal("a relay version that arrived later was not applied")
	}
}

// An invalid relay copy does not replace the snapshot's valid roster: the longest chain that verifies is taken.
func TestRosterInvalidRelayCopyIgnored(t *testing.T) {
	g, next := vectorCase(t, genesisCase), vectorCase(t, changedCase)
	c, buf := rosterCache(t, g.GenesisHash, "")
	if err := c.SetRelayRoster([][]byte{[]byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(rosterSnapshot(1, next.Envelopes, rosterUsers(next.Expect.Admins))); err != nil {
		t.Fatal(err)
	}
	added := next.Expect.Admins[1]
	if !c.IsAdmin(added.UserID, added.RootKeyID) {
		t.Fatalf("valid snapshot roster lost to an invalid relay copy; log: %s", buf.String())
	}
}

// RosterInfo reports legacy without a genesis, invalid while a pinned roster has nothing accepted, and the accepted
// version and hash once a roster is in force.
func TestRosterInfoReportsState(t *testing.T) {
	legacy, _ := rosterCache(t, "", "")
	if got := legacy.RosterInfo(); got.State != RosterLegacy || got.Version != 0 {
		t.Fatalf("legacy cache reported %+v", got)
	}

	v := vectorCase(t, genesisCase)
	c, _ := rosterCache(t, v.GenesisHash, "")
	if got := c.RosterInfo(); got.State != RosterInvalid {
		t.Fatalf("pinned cache with no roster reported %+v, want invalid", got)
	}

	if err := c.Put(rosterSnapshot(1, v.Envelopes, rosterUsers(v.Expect.Admins))); err != nil {
		t.Fatal(err)
	}
	got := c.RosterInfo()
	if got.State != RosterVerified || got.Version != v.Expect.Version {
		t.Fatalf("accepted roster reported %+v, want verified version %d", got, v.Expect.Version)
	}
	if want, err := policy.RosterHash(v.Envelopes[v.Expect.Version-1]); err != nil || got.Hash != want {
		t.Fatalf("hash %q (err %v), want %q", got.Hash, err, want)
	}
}

// forkChains returns two valid chains that share the genesis and disagree from version 2 on: the changed case's chain,
// and the chain whose version 2 revokes a passkey. Each verifies from the genesis on its own.
func forkChains(t *testing.T) (rosterVector, rosterVector) {
	t.Helper()
	return vectorCase(t, changedCase), vectorCase(t, revokedPasskeyCase)
}

// equivocation counts the conflict log lines.
func equivocation(buf *bytes.Buffer) int {
	return strings.Count(buf.String(), ReasonRosterConflict)
}

// A snapshot that holds a version whose rival (another valid version of the same number) arrives later is a conflict:
// the held state stays in force, and the conflict is logged once.
func TestRosterSameVersionForkIsConflictAndHeldKept(t *testing.T) {
	a, b := forkChains(t)
	users := rosterUsers(a.Expect.Admins)
	c, buf := rosterCache(t, a.GenesisHash, "")
	if err := c.Put(rosterSnapshot(1, a.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(rosterSnapshot(2, b.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if got := c.RosterInfo(); got.State != RosterConflict || got.Version != a.Expect.Version || got.Hash != a.Expect.HeadHash {
		t.Fatalf("roster info %+v, want conflict keeping version %d", got, a.Expect.Version)
	}
	held := a.Expect.Admins[1]
	if !c.IsAdmin(held.UserID, held.RootKeyID) {
		t.Fatal("the held administrators were dropped by a fork")
	}
	if err := c.Put(rosterSnapshot(3, b.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if n := equivocation(buf); n != 1 {
		t.Fatalf("conflict logged %d times, want once; log %s", n, buf.String())
	}
}

// A relay copy that forks from the held roster is a conflict too, and the conflict clears when the relay agrees again.
func TestRosterRelayForkIsConflictUntilCopiesAgree(t *testing.T) {
	a, b := forkChains(t)
	users := rosterUsers(a.Expect.Admins)
	c, _ := rosterCache(t, a.GenesisHash, "")
	if err := c.Put(rosterSnapshot(1, a.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if err := c.SetRelayRoster(relayVersions(t, b.Envelopes)); err != nil {
		t.Fatal(err)
	}
	if got := c.RosterInfo(); got.State != RosterConflict {
		t.Fatalf("relay fork left the state %+v, want conflict", got)
	}
	held := a.Expect.Admins[1]
	if !c.IsAdmin(held.UserID, held.RootKeyID) {
		t.Fatal("a relay fork advanced or dropped the held roster")
	}
	if err := c.SetRelayRoster(relayVersions(t, a.Envelopes)); err != nil {
		t.Fatal(err)
	}
	if got := c.RosterInfo(); got.State != RosterVerified || got.Version != a.Expect.Version {
		t.Fatalf("agreeing copies left the state %+v, want verified version %d", got, a.Expect.Version)
	}
}

// The snapshot's chain and the relay's chain, both valid and neither held yet, that disagree at the same version: nothing
// is accepted.
func TestRosterSnapshotAndRelayDisagreeIsConflict(t *testing.T) {
	a, b := forkChains(t)
	var buf bytes.Buffer
	c := NewCache(clock)
	if err := c.SetRelayRoster(relayVersions(t, b.Envelopes)); err != nil {
		t.Fatal(err)
	}
	c.SetAdminRoster(a.GenesisHash, rosterVerifier, slog.New(slog.NewTextHandler(&buf, nil)))
	users := rosterUsers(a.Expect.Admins)
	if err := c.Put(rosterSnapshot(1, a.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if got := c.RosterInfo(); got.State != RosterConflict || got.Version != 0 {
		t.Fatalf("roster info %+v, want conflict with nothing held", got)
	}
	held := a.Expect.Admins[1]
	if c.IsAdmin(held.UserID, held.RootKeyID) {
		t.Fatal("administrator granted while the copies disagree")
	}
	if n := equivocation(&buf); n != 1 {
		t.Fatalf("conflict logged %d times, want once; log %s", n, buf.String())
	}
}

// A longer valid chain must extend the persisted chain. One that replaces a held version is a conflict, at that version.
func TestRosterLongerForkDoesNotExtendPersisted(t *testing.T) {
	a, b := forkChains(t)
	users := rosterUsers(a.Expect.Admins)
	path := filepath.Join(t.TempDir(), "directory.json")
	c, _ := rosterCache(t, a.GenesisHash, path)
	if err := c.Put(rosterSnapshot(1, a.Envelopes[:2], users)); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(rosterSnapshot(2, b.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if got := c.RosterInfo(); got.State != RosterConflict || got.Version != 2 {
		t.Fatalf("roster info %+v, want conflict at persisted version 2", got)
	}
	if c.conflict == nil || c.conflict.Version != 2 {
		t.Fatalf("conflict %+v, want version 2", c.conflict)
	}
	if f := readWatermark(t, path); f.Roster == nil || f.Roster.Version != 2 {
		t.Fatalf("persisted roster %+v, want the held version 2", f.Roster)
	}
}

// A shorter valid fork that disagrees with the held chain is a conflict too; a shorter prefix of it is only a rollback.
func TestRosterShorterForkIsConflictAndPrefixIsRollback(t *testing.T) {
	a, b := forkChains(t)
	users := rosterUsers(a.Expect.Admins)
	c, buf := rosterCache(t, a.GenesisHash, "")
	if err := c.Put(rosterSnapshot(1, a.Envelopes, users)); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(rosterSnapshot(2, a.Envelopes[:2], users)); err != nil {
		t.Fatal(err)
	}
	if got := c.RosterInfo(); got.State != RosterVerified || got.Version != 3 {
		t.Fatalf("a prefix of the held chain changed the state to %+v", got)
	}
	if !strings.Contains(buf.String(), ReasonRosterRollback) || equivocation(buf) != 0 {
		t.Fatalf("log %q: a prefix must be a rollback, not a conflict", buf.String())
	}
	if err := c.Put(rosterSnapshot(3, b.Envelopes[:2], users)); err != nil {
		t.Fatal(err)
	}
	if got := c.RosterInfo(); got.State != RosterConflict || c.conflict == nil || c.conflict.Version != 2 {
		t.Fatalf("shorter fork: roster info %+v conflict %+v, want conflict at version 2", got, c.conflict)
	}
}

// With a genesis pinned and no verified roster, the directory's administrator flag grants nothing: not IsAdmin, not the
// administrator chains, not the principals index (Admins) and not Member. This holds for a snapshot with no roster and
// for one whose roster does not verify.
func TestPinnedGenesisGrantsNoAdminFromFlag(t *testing.T) {
	a := vectorCase(t, changedCase)
	invalid := vectorCase(t, invalidCase)
	admin := a.Expect.Admins[1]
	users := rosterUsers(a.Expect.Admins)
	for name, envs := range map[string][]policy.Envelope{"no roster": nil, "invalid roster": invalid.Envelopes} {
		t.Run(name, func(t *testing.T) {
			c, _ := rosterCache(t, a.GenesisHash, "")
			if err := c.Put(rosterSnapshot(1, envs, users)); err != nil {
				t.Fatal(err)
			}
			if c.IsAdmin(admin.UserID, admin.RootKeyID) {
				t.Fatal("IsAdmin granted from the directory flag")
			}
			if chains, _, ok := c.AdminChains(); !ok || len(chains) != 0 {
				t.Fatalf("administrator chains %+v (ok %v), want none", chains, ok)
			}
			if ids, _, ok := c.Admins(); !ok || len(ids) != 0 {
				t.Fatalf("principals index admins %v (ok %v), want none", ids, ok)
			}
			if _, flag, ok := c.Member(admin.UserID); !ok || flag {
				t.Fatalf("Member reports admin %v (ok %v), want no admin", flag, ok)
			}
		})
	}
}
