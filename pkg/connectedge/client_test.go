//go:build connect2

package connectedge

import (
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

type stubCarrier struct {
	transport.Session
	closed bool
}

func (s *stubCarrier) Close() error { s.closed = true; return nil }

func TestMeshServiceTrust(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kid := policy.KeyIDFor(pub)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"keys":[{"kid":%q,"x":%q}]}`, kid, policy.EncodeBase64URL(pub))
	}))
	defer origin.Close()
	trust := new(Trust)
	if _, err = New("gateway", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), &stubCarrier{}, trust, policy.Verifier{}); err == nil {
		t.Fatal("accepted missing trust")
	}
	if err = trust.RefreshKeys(t.Context(), origin.Client(), origin.URL); err != nil {
		t.Fatal(err)
	}
	_, service, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	carrier := &stubCarrier{}
	if _, err = New("machine", service, carrier, trust, policy.Verifier{}); err == nil {
		t.Fatal("accepted machine role")
	}
	c, err := New("gateway", service, carrier, trust, policy.Verifier{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.DialTerminal(t.Context(), "machine", "key"); err == nil {
		t.Fatal("gateway dialed terminal")
	}
	if err = c.Close(); err != nil || !carrier.closed {
		t.Fatal("did not close carrier")
	}
}
