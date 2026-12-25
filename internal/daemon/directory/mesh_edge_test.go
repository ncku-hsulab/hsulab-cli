package directory

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestMeshEdge(t *testing.T) {
	portal, edge := newPortalKey(t), newPortalKey(t)
	now := vectorNow
	cache := NewCache(clock)
	var keys KeySet
	if err := keys.AcceptOrigin(PortalKeys{Keys: []JWK{portal.jwk}}); err != nil {
		t.Fatal(err)
	}
	cache.SetMeshSignerTrust(&keys, nil)
	body := meshEdgeBody{
		Type: "hsulab.mesh-edge/1", PublicKey: edge.jwk.X,
		IssuedAt: policy.NewTimestamp(now), ExpiresAt: policy.NewTimestamp(now.Add(10 * time.Minute)),
	}
	sign := func(raw string) MeshSignerProof { return MeshSignerProof(portal.sign(t, raw)) }
	reject := func(proof MeshSignerProof, kind string, at time.Time) {
		t.Helper()
		if pin, expires, err := cache.VerifyMeshEdge(proof, kind, at); err == nil || pin.ID != "" || !expires.IsZero() {
			t.Fatal("accepted invalid edge proof")
		}
	}
	for _, kind := range []string{"web-terminal", "gateway"} {
		body.Kind = kind
		raw, err := jcs.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		proof := sign(string(raw))
		pin, expires, err := cache.VerifyMeshEdge(proof, kind, now)
		if err != nil || pin.ID != edge.jwk.KID || pin.Type != policy.KeyTypeEd25519 || !bytes.Equal(pin.Public, edge.pub) || !expires.Equal(body.ExpiresAt.Time) {
			t.Fatal("valid edge proof rejected", err)
		}
		reject(proof, kind, now.Add(-time.Second))
		reject(proof, kind, expires)
	}
	raw, err := jcs.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	proof := sign(s)
	reject(proof, "web-terminal", now)
	reject(sign(strings.Replace(s, "gateway", "machine", 1)), "machine", now)
	for _, bad := range []string{
		" " + s, `{"extra":1,` + s[1:], `{"kind":"gateway",` + s[1:],
		strings.Replace(s, "mesh-edge", "mesh-signer", 1),
		strings.Replace(s, "Z", ".000Z", 1),
		strings.Replace(s, body.ExpiresAt.Format(time.RFC3339), now.Add(11*time.Minute).Format(time.RFC3339), 1),
		strings.Replace(s, edge.jwk.X, policy.EncodeBase64URL(edge.pub[:31]), 1),
		strings.Replace(s, edge.jwk.X, edge.jwk.X+"=", 1),
	} {
		reject(sign(bad), "gateway", now)
	}
	tampered := proof
	tampered.Body = strings.Replace(s, edge.jwk.X, portal.jwk.X, 1)
	reject(tampered, "gateway", now)
	if err := keys.AcceptOrigin(PortalKeys{Keys: []JWK{newPortalKey(t).jwk}}); err != nil {
		t.Fatal(err)
	}
	reject(proof, "gateway", now)
}
