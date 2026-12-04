package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/automation"
)

// automationPortal is a fake Portal for the automation grant. It records the token form it received.
type automationPortal struct {
	t            *testing.T
	pub          ed25519.PublicKey
	challenge    string
	form         url.Values
	challenge429 bool
	refuse       bool
}

func (p *automationPortal) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/cli/automation/challenge", func(w http.ResponseWriter, r *http.Request) {
		if p.challenge429 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate_limited"}`))
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			p.t.Errorf("challenge content type %q", ct)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			p.t.Error(err)
		}
		if len(body) != 2 || body["username"] != "robot" || body["keyId"] != automation.KeyID(p.pub) {
			p.t.Errorf("challenge body %v", body)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"challengeId": "6f1c0a52-3c1e-4f43-9a55-0d1f2b6b8e11", "challenge": p.challenge, "expiresAt": "2026-12-04T10:05:00Z",
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			p.t.Error(err)
		}
		p.form = r.PostForm
		if p.refuse {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "refresh_token": "rt", "expires_in": 300, "token_type": "Bearer"})
	})
	return mux
}

func TestAutomationLoginSignsTheCanonicalDocument(t *testing.T) {
	key, _, err := automation.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	portal := &automationPortal{t: t, pub: pub, challenge: "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80"}
	srv := httptest.NewServer(portal.handler())
	defer srv.Close()
	server := ServerConfig{ClientID: "hsulab-cli", PortalResource: "portal-api", WebsiteResource: "site-api", TokenEndpoint: srv.URL + "/token"}
	now := time.Date(2026, 12, 4, 10, 0, 0, 123456789, time.FixedZone("CST", 8*3600))

	result, err := AutomationLogin(context.Background(), srv.Client(), server, srv.URL+"/", "robot", key, now)
	if err != nil {
		t.Fatal(err)
	}
	if result.Token.RefreshToken != "rt" {
		t.Fatalf("token %+v", result.Token)
	}
	form := portal.form
	want := map[string]string{
		"grant_type":   "urn:hsulab:params:oauth:grant-type:automation-key",
		"client_id":    "hsulab-cli",
		"challenge_id": "6f1c0a52-3c1e-4f43-9a55-0d1f2b6b8e11",
		"scope":        Scopes,
	}
	for k, v := range want {
		if form.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, form.Get(k), v)
		}
	}
	if got := form["resource"]; len(got) != 2 || got[0] != "portal-api" || got[1] != "site-api" {
		t.Errorf("resource = %v", got)
	}
	if len(form) != 7 {
		t.Errorf("unexpected parameters: %v", form)
	}
	// The document is written out here by hand, keys in JCS order, so the test does not trust the encoder.
	expected := fmt.Sprintf(`{"challenge":%q,"issuedAt":"2026-12-04T02:00:00Z","keyId":%q,"origin":%q,"type":"hsulab.automation-login/1","username":"robot"}`,
		portal.challenge, automation.KeyID(pub), srv.URL)
	assertion, err := base64.RawURLEncoding.DecodeString(form.Get("assertion"))
	if err != nil {
		t.Fatal(err)
	}
	if string(assertion) != expected {
		t.Fatalf("document\n%s\nwant\n%s", assertion, expected)
	}
	sig, err := base64.RawURLEncoding.DecodeString(form.Get("signature"))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, assertion, sig) {
		t.Fatal("the signature does not verify over the assertion bytes")
	}
}

func TestAutomationLoginReportsPortalErrors(t *testing.T) {
	key, _, err := automation.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	for _, tc := range []struct {
		name   string
		portal automationPortal
		code   string
	}{
		{"rate limited", automationPortal{challenge429: true}, "rate_limited"},
		{"refused", automationPortal{refuse: true}, "invalid_grant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.portal
			p.t, p.pub, p.challenge = t, pub, "c2Vjb25k"
			srv := httptest.NewServer(p.handler())
			defer srv.Close()
			server := ServerConfig{ClientID: "hsulab-cli", PortalResource: "portal-api", TokenEndpoint: srv.URL + "/token"}
			_, err := AutomationLogin(context.Background(), srv.Client(), server, srv.URL, "robot", key, time.Now())
			var oe *OAuthError
			if !errors.As(err, &oe) || oe.Code != tc.code {
				t.Fatalf("err = %v, want %s", err, tc.code)
			}
		})
	}
}

func TestAutomationEnvForcesTheFileStore(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HSULAB_CONFIG_DIR", dir)
	t.Setenv("HSULAB_CREDENTIAL_STORE", "")
	t.Setenv(automation.EnvKey, filepath.Join(dir, "key.pem"))
	t.Setenv(automation.EnvUser, "robot")
	store, err := NewStore()
	if err != nil {
		t.Fatal(err)
	}
	fs, ok := store.(*fileStore)
	if !ok || fs.path != filepath.Join(dir, "credentials.json") {
		t.Fatalf("store = %#v, want the file store in the settings directory", store)
	}

	t.Setenv(automation.EnvUser, "")
	if _, err := NewStore(); err == nil {
		t.Fatal("only one automation variable must be refused")
	}
}
