package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func idToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

// callback plays the browser following the Portal's redirect to the loopback address.
func callback(target string) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	if err != nil {
		return
	}
	if res, err := http.DefaultClient.Do(req); err == nil {
		_ = res.Body.Close()
	}
}

func TestBrowserLoginWithPKCE(t *testing.T) {
	var challenge string
	server := ServerConfig{Issuer: "https://issuer.test", ClientID: "hsulab-cli", PortalResource: "portal"}
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("code") != "the-code" || pkceChallenge(r.Form.Get("code_verifier")) != challenge || r.Form.Get("resource") != "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at", "expires_in": 300, "refresh_token": "rt",
			"id_token": idToken(t, map[string]any{"iss": server.Issuer, "aud": "hsulab-cli", "sub": "u1", "preferred_username": "alice"}),
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	server.TokenEndpoint = srv.URL + "/token"
	server.AuthorizationEndpoint = srv.URL + "/auth"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := BrowserLogin(ctx, srv.Client(), server, Request{DeviceName: "laptop"}, func(authorize string) {
		u, _ := url.Parse(authorize)
		q := u.Query()
		challenge = q.Get("code_challenge")
		if q.Get("code_challenge_method") != "S256" || q.Get("device_name") != "laptop" {
			t.Errorf("authorization request missing PKCE or device name: %s", authorize)
		}
		// Play the browser: the Portal redirects back to the loopback callback.
		go callback(q.Get("redirect_uri") + "?code=the-code&state=" + url.QueryEscape(q.Get("state")))
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Identity.Username != "alice" || result.Token.RefreshToken != "rt" {
		t.Fatalf("unexpected result %+v", result)
	}
}

func TestBrowserLoginRejectsForgedState(t *testing.T) {
	server := ServerConfig{ClientID: "hsulab-cli", AuthorizationEndpoint: "https://issuer.test/auth"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := BrowserLogin(ctx, http.DefaultClient, server, Request{DeviceName: "laptop"}, func(authorize string) {
		u, _ := url.Parse(authorize)
		go callback(u.Query().Get("redirect_uri") + "?code=x&state=forged")
	})
	if err == nil {
		t.Fatal("forged state accepted")
	}
}

func TestDevicePolling(t *testing.T) {
	pollUnit = time.Millisecond
	t.Cleanup(func() { pollUnit = time.Second })
	polls := 0
	server := ServerConfig{Issuer: "https://issuer.test", ClientID: "hsulab-cli", PortalResource: "portal"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		polls++
		if polls < 2 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "expires_in": 300, "refresh_token": "rt"})
	}))
	defer srv.Close()
	server.TokenEndpoint = srv.URL
	result, err := PollDevice(context.Background(), srv.Client(), server, &DeviceCode{DeviceCode: "dc", Interval: 5, ExpiresIn: 30})
	if err == nil && result.Token.RefreshToken == "rt" && polls == 2 {
		return
	}
	t.Fatalf("polls=%d err=%v", polls, err)
}

func TestIDTokenMustBeForThisClient(t *testing.T) {
	server := ServerConfig{Issuer: "https://issuer.test", ClientID: "hsulab-cli"}
	if _, err := identityFromIDToken(idToken(t, map[string]any{"iss": server.Issuer, "aud": "other"}), server); err == nil {
		t.Fatal("foreign audience accepted")
	}
	if _, err := identityFromIDToken(idToken(t, map[string]any{"iss": "https://evil.test", "aud": "hsulab-cli"}), server); err == nil {
		t.Fatal("foreign issuer accepted")
	}
}

// TestDeviceLoginHintAndMatch: a device-code sign-in names the account it is for, and reads back the number the
// person picks in that account's signed-in app (PROTOCOL.md 12.3.6).
func TestDeviceLoginHintAndMatch(t *testing.T) {
	var hint string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		hint = r.PostForm.Get("login_hint")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code": "dc", "user_code": "ABCD-EFGH", "verification_uri": "https://portal.test/device",
			"expires_in": 600, "interval": 5, "hsulab_match": "42",
		})
	}))
	defer srv.Close()
	server := ServerConfig{ClientID: "hsulab-cli", DeviceAuthorizationEndpoint: srv.URL}
	code, err := StartDevice(context.Background(), srv.Client(), server, Request{DeviceName: "lab", LoginHint: "lin"})
	if err != nil {
		t.Fatal(err)
	}
	if hint != "lin" || code.Match != "42" {
		t.Fatalf("hint %q match %q", hint, code.Match)
	}
}
