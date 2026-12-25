package directory

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

type portalKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	jwk  JWK
}

func newPortalKey(t *testing.T) portalKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return portalKey{pub: pub, priv: priv, jwk: JWK{KID: policy.KeyIDFor(pub), X: policy.EncodeBase64URL(pub)}}
}

func (k portalKey) sign(t *testing.T, body string) Proof {
	t.Helper()
	return Proof{Body: body, Signature: policy.EncodeBase64URL(ed25519.Sign(k.priv, []byte(body))), KID: k.jwk.KID}
}

// issuedNow is the issuedAt Portal would sign for a snapshot made now.
func issuedNow() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func snapshotBody(t *testing.T, kid string, gen uint64, status string) string {
	t.Helper()
	snap := Snapshot{
		Format: 1, Generation: gen, KeyID: kid, IssuedAt: issuedNow(),
		Users: []User{
			{ID: "u1", Status: status, Admin: true, Roles: []string{"r-admin", "r-lab"}, PasskeyKeyIDs: []string{"sha256:u1"}},
			{ID: "u2", Status: "ACTIVE", Roles: []string{"r-lab"}, PasskeyKeyIDs: []string{"sha256:u2"}},
		},
		Roles:      []Role{{ID: "r-admin", Name: "admin"}, {ID: "r-lab", Name: "lab"}},
		ChainRoots: []ChainRoot{{UserID: "u1", RootKeyID: "sha256:u1"}, {UserID: "u2", RootKeyID: "sha256:u2"}},
	}
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestVerifiedSnapshotDrivesRolesAndAdmin(t *testing.T) {
	portal := newPortalKey(t)
	var ks KeySet
	if err := ks.AcceptOrigin(PortalKeys{Keys: []JWK{portal.jwk}}); err != nil {
		t.Fatal(err)
	}
	snap, err := ks.Verify(portal.sign(t, snapshotBody(t, portal.jwk.KID, 7, "ACTIVE")))
	if err != nil {
		t.Fatalf("valid snapshot refused: %v", err)
	}
	c := NewCache(nil)
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
	roles, ok := c.Member("u1")
	if !ok || !c.IsAdmin("u1", "sha256:u1") || len(roles) != 2 {
		t.Fatalf("u1 = %v ok=%v", roles, ok)
	}
	if c.IsAdmin("u1", "sha256:self-made") {
		t.Fatal("administrator through another root")
	}
	if _, ok := c.Member("u2"); !ok || c.IsAdmin("u2", "sha256:u2") {
		t.Fatal("non-admin reported as admin")
	}
	if _, ok := c.Member("nobody"); ok {
		t.Fatal("unknown user is a member")
	}
}

func TestTamperedOrUntrustedSnapshotRefused(t *testing.T) {
	portal, other := newPortalKey(t), newPortalKey(t)
	var ks KeySet
	if err := ks.AcceptOrigin(PortalKeys{Keys: []JWK{portal.jwk}}); err != nil {
		t.Fatal(err)
	}
	body := snapshotBody(t, portal.jwk.KID, 1, "ACTIVE")
	p := portal.sign(t, body)
	p.Body = snapshotBody(t, portal.jwk.KID, 1, "DISABLED") // changed after signing is not what the Portal signed
	if _, err := ks.Verify(p); err == nil {
		t.Fatal("tampered body accepted")
	}
	forged := other.sign(t, body)
	forged.KID = portal.jwk.KID
	if _, err := ks.Verify(forged); err == nil {
		t.Fatal("snapshot signed by another key accepted")
	}
	if _, err := ks.Verify(other.sign(t, body)); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("unknown kid: %v", err)
	}
}

// The trusted set is exactly the set last fetched from the Portal origin: a key that leaves it stops verifying, a new
// key verifies at once, and the set survives a restart.
func TestKeySetIsTheCurrentOriginSet(t *testing.T) {
	first, second := newPortalKey(t), newPortalKey(t)
	path := filepath.Join(t.TempDir(), "portal-keys.json")
	ks, err := OpenKeySet(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Verify(first.sign(t, snapshotBody(t, first.jwk.KID, 1, "ACTIVE"))); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("empty set trusted a key: %v", err)
	}
	if err := ks.AcceptOrigin(PortalKeys{Keys: []JWK{first.jwk}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Verify(first.sign(t, snapshotBody(t, first.jwk.KID, 1, "ACTIVE"))); err != nil {
		t.Fatalf("origin key refused: %v", err)
	}
	if err := ks.AcceptOrigin(PortalKeys{Keys: []JWK{second.jwk}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Verify(first.sign(t, snapshotBody(t, first.jwk.KID, 2, "ACTIVE"))); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("a key that left the origin set still verifies: %v", err)
	}
	reopened, err := OpenKeySet(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.Trusted(); len(got) != 1 || got[0] != second.jwk.KID {
		t.Fatalf("after restart trusted %v, want only %s", got, second.jwk.KID)
	}
	if _, err := reopened.Verify(second.sign(t, snapshotBody(t, second.jwk.KID, 3, "ACTIVE"))); err != nil {
		t.Fatalf("persisted key refused: %v", err)
	}
	// An empty or malformed set changes nothing.
	if err := reopened.AcceptOrigin(PortalKeys{}); err == nil {
		t.Fatal("empty set accepted")
	}
	bad := first.jwk
	bad.KID = second.jwk.KID
	if err := reopened.AcceptOrigin(PortalKeys{Keys: []JWK{bad}}); err == nil {
		t.Fatal("a key whose ID does not match accepted")
	}
	if got := reopened.Trusted(); len(got) != 1 || got[0] != second.jwk.KID {
		t.Fatalf("a refused set changed the trusted keys: %v", got)
	}
}

func TestSnapshotExpiresAfterCacheTTL(t *testing.T) {
	portal := newPortalKey(t)
	var ks KeySet
	if err := ks.AcceptOrigin(PortalKeys{Keys: []JWK{portal.jwk}}); err != nil {
		t.Fatal(err)
	}
	snap, err := ks.Verify(portal.sign(t, snapshotBody(t, portal.jwk.KID, 1, "ACTIVE")))
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	c := NewCache(func() time.Time { return clock })
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(CacheTTL - time.Second)
	if _, ok := c.Member("u1"); !ok {
		t.Fatal("fresh snapshot not used")
	}
	clock = clock.Add(2 * time.Second)
	if _, ok := c.Member("u1"); ok {
		t.Fatal("stale snapshot still grants roles")
	}
}

// A role named "admin" grants no administrator status: only the snapshot's admin indicator does.
func TestRoleNamedAdminIsNotAdministrator(t *testing.T) {
	portal := newPortalKey(t)
	body := `{"format":1,"generation":1,"keyId":"` + portal.jwk.KID + `","issuedAt":"` + issuedNow() + `","users":[{"id":"u3","status":"ACTIVE","admin":false,"roles":["r-admin"],"passkeyKeyIds":["sha256:u3"]}],"roles":[{"id":"r-admin","name":"admin"}],"chainRoots":[{"userId":"u3","rootKeyId":"sha256:u3"}]}`
	var ks KeySet
	if err := ks.AcceptOrigin(PortalKeys{Keys: []JWK{portal.jwk}}); err != nil {
		t.Fatal(err)
	}
	snap, err := ks.Verify(portal.sign(t, body))
	if err != nil {
		t.Fatal(err)
	}
	c := NewCache(nil)
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Member("u3"); !ok || c.IsAdmin("u3", "sha256:u3") {
		t.Fatalf("role named admin made u3 an administrator (member=%v)", ok)
	}
}

// withIssuedAt returns a snapshot body for gen with the given issuedAt.
func withIssuedAt(t *testing.T, kid string, gen uint64, issued time.Time) string {
	t.Helper()
	snap := Snapshot{
		Format: 1, Generation: gen, KeyID: kid, IssuedAt: issued.UTC().Format(time.RFC3339Nano),
		Users: []User{{ID: "u1", Status: "ACTIVE", Admin: true}},
	}
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A snapshot is judged by its signed issuedAt, not by when it arrives (PROTOCOL.md 12.1c, H1): an old one that
// arrives now is stale, and one from the future is refused.
func TestSnapshotFreshnessComesFromIssuedAt(t *testing.T) {
	portal := newPortalKey(t)
	var ks KeySet
	if err := ks.AcceptOrigin(PortalKeys{Keys: []JWK{portal.jwk}}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	c := NewCache(func() time.Time { return now })
	old, err := ks.Verify(portal.sign(t, withIssuedAt(t, portal.jwk.KID, 1, now.Add(-CacheTTL-time.Minute))))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Put(old); !errors.Is(err, ErrSnapshotStale) {
		t.Fatalf("stale issuedAt: %v, want ErrSnapshotStale", err)
	}
	if c.Fresh() {
		t.Fatal("a stale snapshot made the cache fresh")
	}
	future, err := ks.Verify(portal.sign(t, withIssuedAt(t, portal.jwk.KID, 2, now.Add(maxClockSkew+time.Minute))))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Put(future); !errors.Is(err, ErrSnapshotFuture) {
		t.Fatalf("future issuedAt: %v, want ErrSnapshotFuture", err)
	}
	// Within the skew allowance, a snapshot a little ahead of the clock is accepted.
	ahead, err := ks.Verify(portal.sign(t, withIssuedAt(t, portal.jwk.KID, 3, now.Add(maxClockSkew-time.Second))))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Put(ahead); err != nil {
		t.Fatalf("snapshot within the skew allowance refused: %v", err)
	}
	if until, ok := c.FreshUntil(); !ok || !until.Equal(now.Add(maxClockSkew-time.Second).Add(CacheTTL)) {
		t.Fatalf("fresh until %v ok=%v, want issuedAt plus CacheTTL", until, ok)
	}
}

// The next proof is requested while the held snapshot is still fresh, so no decision meets a stale directory.
func TestRefreshIsDueBeforeTheSnapshotGoesStale(t *testing.T) {
	portal := newPortalKey(t)
	var ks KeySet
	if err := ks.AcceptOrigin(PortalKeys{Keys: []JWK{portal.jwk}}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	c := NewCache(func() time.Time { return now })
	if !c.RefreshDue() {
		t.Fatal("an empty cache does not ask for a proof")
	}
	snap, err := ks.Verify(portal.sign(t, withIssuedAt(t, portal.jwk.KID, 1, now)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		age        time.Duration
		due, fresh bool
	}{
		{0, false, true},
		{CacheTTL - RefreshBefore, false, true},
		{CacheTTL - RefreshBefore + time.Second, true, true},
		{CacheTTL, true, true},
		{CacheTTL + time.Second, true, false},
	} {
		now = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC).Add(step.age)
		if c.RefreshDue() != step.due || c.Fresh() != step.fresh {
			t.Fatalf("at %v: due=%v fresh=%v", step.age, c.RefreshDue(), c.Fresh())
		}
	}
}

// A replayed earlier generation is refused, also after a restart: the watermark is on disk (H1).
func TestWatermarkRefusesOlderGenerationAfterRestart(t *testing.T) {
	portal := newPortalKey(t)
	var ks KeySet
	if err := ks.AcceptOrigin(PortalKeys{Keys: []JWK{portal.jwk}}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	path := t.TempDir() + "/directory-state.json"
	c, err := OpenCache(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	gen5, err := ks.Verify(portal.sign(t, withIssuedAt(t, portal.jwk.KID, 5, now)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Put(gen5); err != nil {
		t.Fatal(err)
	}
	gen4, err := ks.Verify(portal.sign(t, withIssuedAt(t, portal.jwk.KID, 4, now)))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Put(gen4); !errors.Is(err, ErrSnapshotOlder) {
		t.Fatalf("older generation in the same run: %v", err)
	}
	reopened, err := OpenCache(path, clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Put(gen4); !errors.Is(err, ErrSnapshotOlder) {
		t.Fatalf("older generation after restart: %v, want ErrSnapshotOlder", err)
	}
	// The same generation, signed again with an issuedAt not earlier, is still accepted, and so is a newer one.
	again, err := ks.Verify(portal.sign(t, withIssuedAt(t, portal.jwk.KID, 5, now.Add(time.Second))))
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Put(again); err != nil {
		t.Fatalf("re-signed current generation refused: %v", err)
	}
	gen6, err := ks.Verify(portal.sign(t, withIssuedAt(t, portal.jwk.KID, 6, now)))
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Put(gen6); err != nil {
		t.Fatalf("newer generation refused: %v", err)
	}
}

func TestSnapshotWithoutIssuedAtRefused(t *testing.T) {
	c := NewCache(nil)
	if err := c.Put(Snapshot{Format: 1, Generation: 1, KeyID: "k"}); !errors.Is(err, ErrNoIssuedAt) {
		t.Fatalf("missing issuedAt: %v", err)
	}
}

// Portal's stream keys come from the Portal origin over HTTPS only (PROTOCOL.md 12.1c, H2).
func TestFetchPortalKeysFromOrigin(t *testing.T) {
	portal := newPortalKey(t)
	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != PortalKeysPath {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []JWK{portal.jwk}})
	}))
	defer srv.Close()
	keys, err := FetchPortalKeys(t.Context(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys.Keys) != 1 || len(keys.MemberKeys) != 0 || keys.Keys[0].KID != portal.jwk.KID {
		t.Fatalf("keys %+v", keys)
	}
	if hits != 1 {
		t.Fatalf("origin hits %d", hits)
	}
	if _, err := FetchPortalKeys(t.Context(), srv.Client(), "http://portal.example"); err == nil {
		t.Fatal("a plain http origin was fetched")
	}
	if _, err := FetchPortalKeys(t.Context(), srv.Client(), srv.URL+"/elsewhere"); err == nil {
		t.Fatal("a 404 answer was accepted as the key set")
	}
}
