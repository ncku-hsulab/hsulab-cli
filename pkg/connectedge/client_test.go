//go:build connect2

package connectedge

import (
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

type stubCarrier struct {
	transport.Session
	closed bool
}

func (s *stubCarrier) Close() error { s.closed = true; return nil }

func TestMeshServiceTrust(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	kid := policy.KeyIDFor(pub)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"keys":[{"kid":%q,"x":%q}]}`, kid, policy.EncodeBase64URL(pub))
	}))
	defer origin.Close()
	trust, err := NewTrust(func() map[string]policy.RevokedKey { return nil })
	if err != nil {
		t.Fatal(err)
	}
	update := func(gen int) error {
		body := fmt.Sprintf(`{"format":1,"generation":%d,"issuedAt":%q,"keyId":%q}`, gen, time.Now().UTC().Format(time.RFC3339Nano), kid)
		return trust.Update(body, kid, ed25519.Sign(priv, []byte(body)))
	}
	if update(2) == nil {
		t.Fatal("trusted unpinned proof")
	}
	if err = trust.RefreshKeys(t.Context(), origin.Client(), origin.URL); err != nil {
		t.Fatal(err)
	}
	if err = update(2); err != nil {
		t.Fatal(err)
	}
	if update(1) == nil {
		t.Fatal("accepted rollback")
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
