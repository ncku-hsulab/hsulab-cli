package authcmd

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

// accountPortal answers the identity call a status check makes.
func accountPortal() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/me", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "11111111-2222-4333-8444-555555555555", "username": "alice", "displayName": "Alice",
			"email": "alice@hsulab.test", "status": "ACTIVE", "roles": []string{"member"},
		})
	})
	return mux
}

// TestStatusShowsAConnectOnlySignIn checks that a sign-in stored with the connect scope says so, and that a
// sign-in stored before the scope existed is a full one.
func TestStatusShowsAConnectOnlySignIn(t *testing.T) {
	for _, tc := range []struct {
		name  string
		scope string
		want  string
	}{
		{"connect only", auth.AccessConnect, auth.AccessConnect},
		{"stored before the scope existed", "", auth.AccessFull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := cmdtest.New(t, accountPortal(), nil)
			manager, err := env.Factory.Auth()
			if err != nil {
				t.Fatal(err)
			}
			creds, err := manager.Credentials()
			if err != nil {
				t.Fatal(err)
			}
			creds.Scope = tc.scope
			if err := manager.Store.Save(creds); err != nil {
				t.Fatal(err)
			}
			if err := env.Run(NewCmd, "status"); err != nil {
				t.Fatalf("status: %v\n%s", err, env.ErrOut)
			}
			var view struct {
				Access string `json:"access"`
			}
			if err := json.Unmarshal(env.Out.Bytes(), &view); err != nil {
				t.Fatalf("status output: %v\n%s", err, env.Out)
			}
			if view.Access != tc.want {
				t.Fatalf("access = %q, want %q", view.Access, tc.want)
			}
		})
	}
}

func TestLoginRejectsAnUnknownScope(t *testing.T) {
	env := cmdtest.New(t, accountPortal(), nil)
	if err := env.Run(NewCmd, "login", "--scope", "admin"); err == nil || err.Code != "usage" {
		t.Fatalf("want a usage error for --scope admin, got %v", err)
	}
}
