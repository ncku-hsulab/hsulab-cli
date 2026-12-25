package daemoncmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
)

func TestVerifierForDerivesTheRPIDFromTheStoredOrigin(t *testing.T) {
	cases := []struct {
		origin, rpID string
		origins      []string
	}{
		{"", "portal.hsulab.net", []string{"https://portal.hsulab.net"}},
		{"https://portal.hsulab.net", "portal.hsulab.net", []string{"https://portal.hsulab.net"}},
		{"http://localhost:5173", "localhost", []string{"http://localhost:5173"}},
		{"http://127.0.0.1:8443", "127.0.0.1", []string{"http://127.0.0.1:8443"}},
		{"https://portal.hsulab.net/", "portal.hsulab.net", []string{"https://portal.hsulab.net"}},
	}
	for _, c := range cases {
		v, err := verifierFor(c.origin)
		if err != nil {
			t.Errorf("%q: %v", c.origin, err)
			continue
		}
		if v.RPID != c.rpID || len(v.Origins) != 1 || v.Origins[0] != c.origins[0] {
			t.Errorf("%q: got RPID %q origins %v; want %q %v", c.origin, v.RPID, v.Origins, c.rpID, c.origins)
		}
	}
}

func TestVerifierForRefusesOtherOrigins(t *testing.T) {
	for _, bad := range []string{
		"http://portal.example",          // plain http only for loopback
		"https://portal.example/path",    // an origin has no path
		"https://portal.example?x=1",     // nor a query
		"ftp://portal.example",           // scheme
		"portal.hsulab.net",              // no scheme
		"https://user@portal.hsulab.net", // no userinfo
	} {
		if _, err := verifierFor(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestNewVerifierTrustsPortalMemberKeys(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := policy.KeyIDFor(pub)
	jwk := directory.JWK{KID: id, X: policy.EncodeBase64URL(pub)}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stream := directory.JWK{KID: policy.KeyIDFor(other), X: policy.EncodeBase64URL(other)}
	var keys directory.KeySet
	v, err := newVerifier("", &keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.MemberKey(id); ok {
		t.Fatal("a key is trusted before Portal listed it")
	}
	if err := keys.AcceptOrigin(directory.PortalKeys{Keys: []directory.JWK{stream}, MemberKeys: []directory.JWK{jwk}}); err != nil {
		t.Fatal(err)
	}
	if key, ok := v.MemberKey(id); !ok || !key.Equal(pub) {
		t.Fatal("the verifier does not follow the key set")
	}
	if v.RPID != Verifier.RPID || v.Now == nil {
		t.Fatalf("%+v", v)
	}
}
