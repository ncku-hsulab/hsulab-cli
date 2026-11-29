package authcmd

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

// devicePortal is a Portal that offers the device flow and approves on the first poll.
func devicePortal(t *testing.T) http.Handler {
	t.Helper()
	var origin string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/cli/config", func(w http.ResponseWriter, r *http.Request) {
		origin = "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": origin, "clientId": "hsulab-cli", "portalResource": "portal-api"})
	})
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": origin, "authorization_endpoint": origin + "/auth", "token_endpoint": origin + "/token",
			"device_authorization_endpoint": origin + "/device/auth",
		})
	})
	mux.HandleFunc("POST /device/auth", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_code": "dc", "user_code": "WDJB-MJHT", "verification_uri": origin + "/device",
			"verification_uri_complete": origin + "/device?user_code=WDJB-MJHT", "expires_in": 600, "interval": 1,
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "portal-token", "expires_in": 300, "refresh_token": "rt2"})
	})
	mux.HandleFunc("GET /api/v1/me", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "11111111-2222-4333-8444-555555555555", "username": "alice", "displayName": "Alice",
			"email": "alice@hsulab.test", "status": "ACTIVE", "roles": []string{"member"}, "nasTier": nil,
		})
	})
	return mux
}

func TestDeviceLoginOpensTheCodeInALocalBrowser(t *testing.T) {
	for _, tc := range []struct {
		name     string
		headless bool
		args     []string
		opened   bool
	}{
		{"desktop --device", false, []string{"login", "--device", "--device-name", "laptop"}, true},
		{"--no-browser", false, []string{"login", "--device", "--no-browser", "--device-name", "laptop"}, false},
		{"headless fallback", true, []string{"login", "--device-name", "box"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := isHeadless
			isHeadless = func() bool { return tc.headless }
			t.Cleanup(func() { isHeadless = previous })
			env := cmdtest.New(t, devicePortal(t), nil)
			var opened []string
			env.Factory.Browser = func(url string) error {
				opened = append(opened, url)
				return nil
			}
			if err := env.Run(NewCmd, tc.args...); err != nil {
				t.Fatalf("login: %v\n%s", err, env.ErrOut)
			}
			status := env.ErrOut.String()
			if !strings.Contains(status, "WDJB-MJHT") {
				t.Fatalf("the code is not printed:\n%s", status)
			}
			if !tc.opened {
				if len(opened) != 0 {
					t.Fatalf("opened %v", opened)
				}
				if !strings.Contains(status, "open this link on any device") {
					t.Fatalf("status:\n%s", status)
				}
				return
			}
			if len(opened) != 1 || !strings.HasSuffix(opened[0], "/device?user_code=WDJB-MJHT") {
				t.Fatalf("opened %v, want the prefilled verification link", opened)
			}
			if !strings.Contains(status, "Check that it shows this code") {
				t.Fatalf("status:\n%s", status)
			}
		})
	}
}
