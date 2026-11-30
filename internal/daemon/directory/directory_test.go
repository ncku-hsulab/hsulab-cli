package directory

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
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

func snapshotBody(t *testing.T, kid string, gen uint64, status string) string {
	t.Helper()
	snap := Snapshot{
		Format: 1, Generation: gen, KeyID: kid,
		Users: []User{{ID: "u1", Status: status, Admin: true, Roles: []string{"r-admin", "r-lab"}}, {ID: "u2", Status: "ACTIVE", Roles: []string{"r-lab"}}},
		Roles: []Role{{ID: "r-admin", Name: "admin"}, {ID: "r-lab", Name: "lab"}},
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
	if err := ks.AcceptSet([]JWK{portal.jwk}); err != nil {
		t.Fatal(err)
	}
	snap, err := ks.Verify(portal.sign(t, snapshotBody(t, portal.jwk.KID, 7, "ACTIVE")))
	if err != nil {
		t.Fatalf("valid snapshot refused: %v", err)
	}
	c := NewCache(nil)
	c.Put(snap)
	roles, admin, ok := c.Member("u1")
	if !ok || !admin || len(roles) != 2 {
		t.Fatalf("u1 = %v admin=%v ok=%v", roles, admin, ok)
	}
	if _, admin, ok := c.Member("u2"); !ok || admin {
		t.Fatal("non-admin reported as admin")
	}
	if _, _, ok := c.Member("nobody"); ok {
		t.Fatal("unknown user is a member")
	}
}

func TestTamperedOrUntrustedSnapshotRefused(t *testing.T) {
	portal, other := newPortalKey(t), newPortalKey(t)
	var ks KeySet
	if err := ks.AcceptSet([]JWK{portal.jwk}); err != nil {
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

// endorse returns a streamKeys entry for next, endorsed by prev over JCS({kid, notBefore, prevKid, x}).
func endorse(t *testing.T, prev, next portalKey, notBefore string) StreamKey {
	t.Helper()
	msg, err := jcs.Marshal(map[string]string{"kid": next.jwk.KID, "notBefore": notBefore, "prevKid": prev.jwk.KID, "x": next.jwk.X})
	if err != nil {
		t.Fatal(err)
	}
	sig := policy.EncodeBase64URL(ed25519.Sign(prev.priv, msg))
	return StreamKey{KID: next.jwk.KID, X: next.jwk.X, NotBefore: notBefore, PrevKID: prev.jwk.KID, Endorsement: &sig}
}

// bodyWithKeys is a snapshot body carrying streamKeys.
func bodyWithKeys(t *testing.T, kid string, gen uint64, keys []StreamKey) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"format": 1, "generation": gen, "keyId": kid, "users": []User{}, "roles": []Role{}, "streamKeys": keys,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A new key is trusted only through an endorsement chain from a trusted key, carried in a snapshot
// signed by a trusted key. A key with no endorsement is refused.
func TestKeyRotationNeedsEndorsementChain(t *testing.T) {
	first, second, rogue := newPortalKey(t), newPortalKey(t), newPortalKey(t)
	var ks KeySet
	if err := ks.AcceptSet([]JWK{first.jwk}); err != nil {
		t.Fatal(err)
	}
	// The rogue key has no endorsement from a trusted key.
	if _, err := ks.Verify(rogue.sign(t, bodyWithKeys(t, rogue.jwk.KID, 1, nil))); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("unendorsed key trusted: %v", err)
	}
	// A snapshot from the first key announces the second.
	e := endorse(t, first, second, "2020-01-01T00:00:00.000Z")
	if _, err := ks.Verify(first.sign(t, bodyWithKeys(t, first.jwk.KID, 2, []StreamKey{e}))); err != nil {
		t.Fatalf("first key snapshot: %v", err)
	}
	if _, err := ks.Verify(second.sign(t, bodyWithKeys(t, second.jwk.KID, 3, []StreamKey{e}))); err != nil {
		t.Fatalf("endorsed key does not verify: %v", err)
	}
	// An endorsement made by the rogue key does not chain from the trusted set.
	bad := endorse(t, rogue, rogue, "2020-01-01T00:00:00.000Z")
	bad.KID = second.jwk.KID
	if _, err := ks.Verify(rogue.sign(t, bodyWithKeys(t, rogue.jwk.KID, 4, []StreamKey{bad}))); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("forged chain accepted: %v", err)
	}
}

// A pin replaces the trusted set with the named keys, and an older pin cannot roll it back.
func TestPortalKeyPinReplacesTrustedSet(t *testing.T) {
	first, second := newPortalKey(t), newPortalKey(t)
	var ks KeySet
	if err := ks.AcceptSet([]JWK{first.jwk}); err != nil {
		t.Fatal(err)
	}
	if err := ks.AcceptSet([]JWK{second.jwk}); err != nil {
		t.Fatal(err)
	}
	t1 := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	if err := ks.Pin([]string{second.jwk.KID}, t1); err != nil {
		t.Fatalf("pin: %v", err)
	}
	if _, err := ks.Verify(first.sign(t, snapshotBody(t, first.jwk.KID, 1, "ACTIVE"))); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("pinned-out key still trusted: %v", err)
	}
	if _, err := ks.Verify(second.sign(t, snapshotBody(t, second.jwk.KID, 2, "ACTIVE"))); err != nil {
		t.Fatalf("pinned key refused: %v", err)
	}
	if err := ks.Pin([]string{first.jwk.KID}, t1.Add(-time.Hour)); !errors.Is(err, ErrPinStale) {
		t.Fatalf("stale pin: %v", err)
	}
}

func TestSnapshotExpiresAfterCacheTTL(t *testing.T) {
	portal := newPortalKey(t)
	var ks KeySet
	if err := ks.AcceptSet([]JWK{portal.jwk}); err != nil {
		t.Fatal(err)
	}
	snap, err := ks.Verify(portal.sign(t, snapshotBody(t, portal.jwk.KID, 1, "ACTIVE")))
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	c := NewCache(func() time.Time { return clock })
	c.Put(snap)
	clock = clock.Add(CacheTTL - time.Second)
	if _, _, ok := c.Member("u1"); !ok {
		t.Fatal("fresh snapshot not used")
	}
	clock = clock.Add(2 * time.Second)
	if _, _, ok := c.Member("u1"); ok {
		t.Fatal("stale snapshot still grants roles")
	}
}

// A role named "admin" grants no administrator status: only the snapshot's admin indicator does.
func TestRoleNamedAdminIsNotAdministrator(t *testing.T) {
	portal := newPortalKey(t)
	body := `{"format":1,"generation":1,"keyId":"` + portal.jwk.KID + `","users":[{"id":"u3","status":"ACTIVE","admin":false,"roles":["r-admin"]}],"roles":[{"id":"r-admin","name":"admin"}]}`
	var ks KeySet
	if err := ks.AcceptSet([]JWK{portal.jwk}); err != nil {
		t.Fatal(err)
	}
	snap, err := ks.Verify(portal.sign(t, body))
	if err != nil {
		t.Fatal(err)
	}
	c := NewCache(nil)
	c.Put(snap)
	if _, admin, ok := c.Member("u3"); !ok || admin {
		t.Fatalf("role named admin made u3 an administrator (ok=%v admin=%v)", ok, admin)
	}
}
