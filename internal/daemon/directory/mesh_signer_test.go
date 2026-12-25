package directory

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestMeshSigner(t *testing.T) {
	portal := newPortalKey(t)
	var keys KeySet
	if err := keys.AcceptOrigin(PortalKeys{Keys: []JWK{portal.jwk}}); err != nil {
		t.Fatal(err)
	}
	now := vectorNow
	c := NewCache(func() time.Time { return now })
	const user, root, key = "u1", "sha256:u1", "sha256:device"
	put := func(status, current, passkey string) {
		t.Helper()
		if err := c.Put(Snapshot{
			IssuedAt: now.Format(time.RFC3339), Users: []User{{ID: user, Status: status, PasskeyKeyIDs: []string{passkey}}},
			ChainRoots: []ChainRoot{{UserID: user, RootKeyID: current}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("ACTIVE", root, root)
	body := meshSignerBody{
		Type: "hsulab.mesh-signer/1", UserID: user, RootKeyID: root, KeyID: key,
		IssuedAt: policy.NewTimestamp(now), ExpiresAt: policy.NewTimestamp(now.Add(10 * time.Minute)),
	}
	raw, err := jcs.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(s string) MeshSignerProof { return MeshSignerProof(portal.sign(t, s)) }
	valid := sign(string(raw))
	check := func(p MeshSignerProof, at time.Time) error {
		return c.VerifyMeshSigner(p, user, root, key, at)
	}
	if check(valid, now) == nil {
		t.Fatal("accepted before keys and revocations were configured")
	}
	var revoked policy.Revocations
	c.SetMeshSignerTrust(&keys, func(...string) policy.Revocations { return revoked })
	if err := check(valid, now); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{now.Add(-time.Second), now.Add(CacheTTL + time.Second)} {
		if check(valid, at) == nil {
			t.Fatal("accepted future proof or stale directory")
		}
	}
	for _, fields := range [][3]string{{"other", root, key}, {user, "other", key}, {user, root, "other"}} {
		if c.VerifyMeshSigner(valid, fields[0], fields[1], fields[2], now) == nil {
			t.Fatal("accepted a different binding")
		}
	}
	s := string(raw)
	for _, bad := range []string{
		" " + s, `{"extra":true,` + s[1:], `{"keyId":"bad",` + s[1:],
		strings.Replace(s, "mesh-signer/1", "mesh-signer/2", 1),
		strings.Replace(s, "Z", ".000Z", 1),
		strings.Replace(s, body.ExpiresAt.Format(time.RFC3339), now.Add(11*time.Minute).Format(time.RFC3339), 1),
	} {
		if check(sign(bad), now) == nil {
			t.Fatal("accepted an invalid signed body", bad)
		}
	}
	bad := valid
	bad.Signature += "\n"
	if check(bad, now) == nil {
		t.Fatal("accepted noncanonical signature encoding")
	}
	bad = valid
	bad.Signature = sign("different").Signature
	if check(bad, now) == nil {
		t.Fatal("accepted invalid signature")
	}
	revoked = revoked.With(user, key, policy.RevokedKey{})
	if check(valid, now) == nil {
		t.Fatal("accepted revoked key")
	}
	revoked = policy.Revocations{}.With("other", key, policy.RevokedKey{})
	if err := check(valid, now); err != nil {
		t.Fatal("another member's revocation refused the signer", err)
	}
	revoked = policy.Revocations{}.With(user, root, policy.RevokedKey{})
	if err := check(valid, now); err != nil {
		t.Fatal("a revoked root refused a live signer", err)
	}
	revoked = nil
	for _, state := range [][3]string{{"DISABLED", root, root}, {"ACTIVE", "new", root}, {"ACTIVE", root, "new"}} {
		put(state[0], state[1], state[2])
		if check(valid, now) == nil {
			t.Fatal("accepted stale account binding")
		}
	}
	now = body.ExpiresAt.Add(-time.Second)
	put("ACTIVE", root, root)
	if check(valid, now) != nil || check(valid, body.ExpiresAt.Time) == nil {
		t.Fatal("wrong validity boundary")
	}
	if err := keys.AcceptOrigin(PortalKeys{Keys: []JWK{newPortalKey(t).jwk}}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(check(valid, now), ErrUntrustedKey) {
		t.Fatal("removed stream key still trusted")
	}
}

func TestMeshSignerProofShape(t *testing.T) {
	const wire = `{"kid":"a","body":"{}","signature":"b"}`
	var proof MeshSignerProof
	if err := json.Unmarshal([]byte(wire), &proof); err != nil || proof.KID != "a" || proof.Signature != "b" || proof.Body != "{}" {
		t.Fatal("bad proof decoding", err)
	}
	for _, bad := range []string{`{"kid":"a",` + wire[1:], `{"extra":true,` + wire[1:], `{"kid":"a","signature":"b"}`} {
		if json.Unmarshal([]byte(bad), &proof) == nil {
			t.Fatal("bad proof shape accepted", bad)
		}
	}
}
