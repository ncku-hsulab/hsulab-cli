package machinecmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

func TestJoinTokenPinsIssuer(t *testing.T) {
	portal := http.NewServeMux()
	portal.HandleFunc("POST /api/v1/me/connect-token", func(w http.ResponseWriter, _ *http.Request) {
		hvWriteJSON(w, 200, map[string]any{"access_token": "fixture", "expires_in": 300})
	})
	env := cmdtest.New(t, portal, nil)
	key, err := enrollmentKey(env.Factory)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := key.Pinned()
	if err != nil {
		t.Fatal(err)
	}
	admin := policy.SignerChain{UserID: testUserID, RootKeyID: policy.KeyIDFor(make([]byte, 32))}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/device-keys", func(w http.ResponseWriter, _ *http.Request) { hvWriteJSON(w, 200, admin) })
	mux.HandleFunc("POST /api/v1/join-tokens", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Document json.RawMessage }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		envelope, err := policy.DecodeEnvelope(body.Document)
		if err != nil {
			t.Error(err)
			return
		}
		token, err := policy.AcceptJoinToken(envelope, pin, policy.Verifier{}, time.Now())
		if err != nil || token.IssuedBy != admin.UserID || len(token.Signers) != 1 || token.Signers[0] != admin || token.MaxUses != 6 {
			t.Errorf("issuer, signer or count mismatch: %v", err)
			return
		}
		hvWriteJSON(w, 201, map[string]any{"id": token.TokenID})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("HSULAB_CONNECT", srv.URL+"/api/v1")
	if err := env.Run(newJoinTokenCmd, "--count", "6", "--expires", "30m"); err != nil {
		t.Fatal(err)
	}
}
