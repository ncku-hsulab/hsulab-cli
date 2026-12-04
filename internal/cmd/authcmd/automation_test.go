package authcmd

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/automation"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

// automationGrants is a Portal that signs in only with the automation grant and records each one.
type automationGrants struct {
	mu         sync.Mutex
	challenges int
	grants     int
	browser    bool // a browser or device sign-in was attempted
	pub        ed25519.PublicKey
}

func (g *automationGrants) handler(t *testing.T) http.Handler {
	t.Helper()
	mux := devicePortal(t).(*http.ServeMux)
	outer := http.NewServeMux()
	outer.Handle("/", mux)
	outer.HandleFunc("POST /device/auth", func(w http.ResponseWriter, _ *http.Request) {
		g.mu.Lock()
		g.browser = true
		g.mu.Unlock()
		http.Error(w, "no", http.StatusBadRequest)
	})
	outer.HandleFunc("POST /api/v1/cli/automation/challenge", func(w http.ResponseWriter, _ *http.Request) {
		g.mu.Lock()
		g.challenges++
		g.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"challengeId": "c1", "challenge": "Y2hhbGxlbmdl", "expiresAt": "2026-12-04T10:05:00Z"})
	})
	outer.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") == "urn:hsulab:params:oauth:grant-type:automation-key" {
			payload, _ := base64.RawURLEncoding.DecodeString(r.PostForm.Get("assertion"))
			sig, _ := base64.RawURLEncoding.DecodeString(r.PostForm.Get("signature"))
			if !ed25519.Verify(g.pub, payload, sig) || !strings.Contains(string(payload), `"username":"robot"`) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			g.mu.Lock()
			g.grants++
			g.mu.Unlock()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "portal-token", "expires_in": 300, "refresh_token": "rt-auto"})
	})
	return outer
}

// automationEnv is a CLI with no stored sign-in and the automation variables set.
func automationEnv(t *testing.T) (*cmdtest.Env, *automationGrants) {
	t.Helper()
	previous := isHeadless
	isHeadless = func() bool { return true }
	t.Cleanup(func() { isHeadless = previous })
	grants := &automationGrants{}
	env := cmdtest.New(t, grants.handler(t), nil)
	path := filepath.Join(t.TempDir(), "robot.pem")
	key, data, err := automation.Generate()
	if err != nil {
		t.Fatal(err)
	}
	grants.pub = key.Public().(ed25519.PublicKey)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(automation.EnvKey, path)
	t.Setenv(automation.EnvUser, "robot")
	t.Setenv("HSULAB_CONNECT", "http://127.0.0.1:1/api/v1")
	manager, err := env.Factory.Auth()
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Store.Delete(manager.Portal); err != nil {
		t.Fatal(err)
	}
	return env, grants
}

func TestAutomationLoginUsesTheKeyGrant(t *testing.T) {
	env, grants := automationEnv(t)
	if err := env.Run(NewCmd, "login"); err != nil {
		t.Fatalf("login: %v\n%s", err, env.ErrOut)
	}
	if grants.challenges != 1 || grants.grants != 1 || grants.browser {
		t.Fatalf("challenges %d, grants %d, browser %v", grants.challenges, grants.grants, grants.browser)
	}
	manager, _ := env.Factory.Auth()
	creds, err := manager.Credentials()
	if err != nil || creds.RefreshToken != "rt-auto" {
		t.Fatalf("stored %+v, %v", creds, err)
	}
	if !strings.Contains(env.ErrOut.String(), "自動化金鑰") {
		t.Errorf("status:\n%s", env.ErrOut)
	}
}

func TestAutomationEnsureAndReverifyUseTheKey(t *testing.T) {
	env, grants := automationEnv(t)
	if err := EnsureSignedIn(context.Background(), env.Factory); err != nil {
		t.Fatalf("ensure: %v\n%s", err, env.ErrOut)
	}
	if grants.grants != 1 {
		t.Fatalf("ensure made %d grants", grants.grants)
	}
	// A usable sign-in is kept.
	if err := EnsureSignedIn(context.Background(), env.Factory); err != nil {
		t.Fatal(err)
	}
	if grants.grants != 1 {
		t.Fatalf("a usable sign-in was replaced (%d grants)", grants.grants)
	}
	// Re-verification is a fresh key sign-in, never a browser.
	if err := ReverifyInline(context.Background(), env.Factory); err != nil {
		t.Fatalf("reverify: %v\n%s", err, env.ErrOut)
	}
	if grants.grants != 2 || grants.challenges != 2 || grants.browser {
		t.Fatalf("challenges %d, grants %d, browser %v", grants.challenges, grants.grants, grants.browser)
	}
}

func TestAutomationLoginNeedsBothVariables(t *testing.T) {
	env, grants := automationEnv(t)
	t.Setenv(automation.EnvUser, "")
	err := env.Run(NewCmd, "login")
	if err == nil || err.Code != "automation_env_incomplete" {
		t.Fatalf("err = %v", err)
	}
	if grants.challenges != 0 || grants.browser {
		t.Fatal("nothing may be attempted with half the variables")
	}
}
