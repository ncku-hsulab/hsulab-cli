package tokencmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/authcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

const (
	tokID     = "5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b"
	ownerID   = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	secret    = "hsp_ab12cd34ef56gh78ij90"
	envSecret = "hsp_envtoken0123456789"
)

// fakePortal is the Portal's API-token endpoints, plus /me, recording what it was sent and with which bearer.
type fakePortal struct {
	mu      sync.Mutex
	bearers []string
	created map[string]any
	rotated map[string]any
	revoked []string
	recent  bool // a recent identity check; create and rotate need one
	// previous is ci-deploy's previousValidUntil in the list ("" means none); revokedPrev counts revoke-previous calls.
	previous    string
	revokedPrev int
}

func tokenJSON(name, expires string, revoked bool) string {
	rev := "null"
	if revoked {
		rev = `"2026-12-01T00:00:00Z"`
	}
	return `{"id":"` + tokID + `","name":"` + name + `","prefix":"hsp_ab12cd","scopes":["apps:read","apps:write"],
		"owner":{"id":"` + ownerID + `","displayName":"Ada","username":"ada"},"expiresAt":"` + expires + `","lastUsedAt":null,"lastUsedFrom":null,
		"rotatedAt":null,"previousValidUntil":null,"revokedAt":` + rev + `,"createdAt":"2026-12-06T00:00:00Z"}`
}

func (p *fakePortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.bearers = append(p.bearers, r.Method+" "+r.URL.Path+" "+bearer)
	w.Header().Set("Content-Type", "application/json")
	body := map[string]any{}
	_ = json.NewDecoder(r.Body).Decode(&body)
	// Like the Portal: an API token may call /me, never the token endpoints.
	if strings.HasPrefix(bearer, "hsp_") {
		if r.URL.Path == "/api/v1/me" {
			if bearer != envSecret {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"invalid_token"}`)
				return
			}
			_, _ = io.WriteString(w, `{"id":"`+ownerID+`","username":"ada","displayName":"Ada","email":"ada@example.edu","status":"ACTIVE","roles":["member"],"createdAt":"2026-12-01T00:00:00Z"}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"api_token_not_allowed"}`)
		return
	}
	list := `{"items":[` + tokenJSON("ci-deploy", "2027-03-01T00:00:00Z", false) + `,` + strings.Replace(tokenJSON("old", "2026-01-01T00:00:00Z", true), tokID, "6e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b", 1) + `],
		"scopes":[{"scope":"apps:read","label":"讀取應用","detail":"列出與查看應用"},{"scope":"apps:write","label":"管理應用","detail":"建立與修改應用"},{"scope":"status:read","label":"服務狀態","detail":"讀取服務狀態"}],
		"maxDays":365,"defaultDays":90,"maxActive":20}`
	if p.previous != "" {
		list = strings.Replace(list, `"previousValidUntil":null`, `"previousValidUntil":"`+p.previous+`"`, 1)
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == mePath+"/"+tokID+"/revoke-previous":
		if p.previous == "" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"not_found"}`)
			return
		}
		p.revokedPrev++
		p.previous = ""
		_, _ = io.WriteString(w, tokenJSON("ci-deploy", "2027-03-01T00:00:00Z", false))
	case r.Method == http.MethodPost && r.URL.Path == mePath+"/"+tokID+"/rotate" && !p.recent:
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"recent_login_required"}`)
	case r.Method == http.MethodGet && (r.URL.Path == mePath || r.URL.Path == adminPath):
		_, _ = io.WriteString(w, list)
	case r.Method == http.MethodPost && r.URL.Path == mePath:
		if !p.recent {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"recent_login_required"}`)
			return
		}
		p.created = body
		_, _ = io.WriteString(w, `{"token":"`+secret+`","item":`+tokenJSON("ci-deploy", "2027-03-06T00:00:00Z", false)+`}`)
	case r.Method == http.MethodPost && r.URL.Path == mePath+"/"+tokID+"/rotate":
		p.rotated = body
		_, _ = io.WriteString(w, `{"token":"`+secret+`","item":`+strings.Replace(tokenJSON("ci-deploy", "2027-03-01T00:00:00Z", false), `"previousValidUntil":null`, `"previousValidUntil":"2026-12-06T01:00:00Z"`, 1)+`}`)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/revoke"):
		p.revoked = append(p.revoked, r.URL.Path)
		_, _ = io.WriteString(w, `{"ok":true}`)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"not_found"}`)
	}
}

func TestCreatePrintsTheSecretOnceWithAWarning(t *testing.T) {
	defer i18n.Set(i18n.Chinese)()
	p := &fakePortal{recent: true}
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "create", "--name", "ci-deploy", "--scope", "apps:read", "--scope", "apps:write", "--scope", "apps:read", "--expires", "12w"); err != nil {
		t.Fatal(err)
	}
	if p.created["name"] != "ci-deploy" || p.created["expiresInDays"] != float64(84) {
		t.Fatalf("sent %v", p.created)
	}
	if scopes, _ := p.created["scopes"].([]any); len(scopes) != 2 {
		t.Fatalf("scopes must be deduplicated: %v", p.created["scopes"])
	}
	if !strings.Contains(env.Out.String(), secret) {
		t.Fatalf("the secret goes to stdout: %s", env.Out)
	}
	if strings.Contains(env.ErrOut.String(), secret) || !strings.Contains(env.ErrOut.String(), "只會顯示這一次") {
		t.Fatalf("stderr carries the warning, never the secret: %s", env.ErrOut)
	}
}

func TestCreateDefaultsAndLocalChecks(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := &fakePortal{recent: true}
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "create", "--name", "bot", "--scope", "status:read"); err != nil {
		t.Fatal(err)
	}
	if p.created["expiresInDays"] != float64(90) {
		t.Fatalf("the Portal's default (90 days) must be used: %v", p.created)
	}
	for _, args := range [][]string{
		{"create", "--scope", "apps:read"},
		{"create", "--name", "x"},
		{"create", "--name", "x", "--scope", "admin:all"},
		{"create", "--name", "x", "--scope", "apps:read", "--expires", "2y"},
		{"create", "--name", "x", "--scope", "apps:read", "--expires", "soon"},
	} {
		if err := env.Run(NewCmd, args...); err == nil || err.Exit != clierr.ExitUsage {
			t.Errorf("%v: want a usage error, got %v", args, err)
		}
	}
}

func TestCreateNeedsARecentCheck(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env := cmdtest.New(t, &fakePortal{}, nil)
	err := env.Run(NewCmd, "create", "--name", "bot", "--scope", "status:read")
	if err == nil || err.Code != "recent_login_required" || !strings.Contains(err.Hint, "hsulab auth verify") {
		t.Fatalf("got %+v", err)
	}
}

func TestListShowsStates(t *testing.T) {
	defer i18n.Set(i18n.English)()
	env := cmdtest.New(t, &fakePortal{}, nil)
	env.Factory.Output.Format = "table"
	env.Factory.Now = func() time.Time { return time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC) }
	if err := env.Run(NewCmd, "list"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ci-deploy", "hsp_ab12cd…", "apps:read, apps:write", "active", "revoked"} {
		if !strings.Contains(env.Out.String(), want) {
			t.Errorf("list lacks %q:\n%s", want, env.Out)
		}
	}
}

func TestRotateAndRevokeByName(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := &fakePortal{recent: true}
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "rotate", "ci-deploy"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("rotate asks first: %v", err)
	}
	if err := env.Run(NewCmd, "rotate", "ci-deploy", "--overlap", "6", "--yes"); err != nil {
		t.Fatal(err)
	}
	if p.rotated["overlapHours"] != float64(6) || !strings.Contains(env.Out.String(), secret) {
		t.Fatalf("rotate sent %v, out %s", p.rotated, env.Out)
	}
	if err := env.Run(NewCmd, "revoke", "old", "--yes"); err == nil || err.Exit != clierr.ExitNotFound {
		t.Fatalf("a revoked token is not revoked again: %v", err)
	}
	if err := env.Run(NewCmd, "revoke", "hsp_ab12cd", "--yes"); err != nil {
		t.Fatal(err)
	}
	if err := env.Run(NewCmd, "revoke", "ci-deploy", "--all", "--yes"); err != nil {
		t.Fatal(err)
	}
	if len(p.revoked) != 2 || p.revoked[0] != mePath+"/"+tokID+"/revoke" || p.revoked[1] != adminPath+"/"+tokID+"/revoke" {
		t.Fatalf("revoked %v", p.revoked)
	}
}

// Without --overlap the Portal's default (24 hours) applies; a stale sign-in gets the auth verify hint.
func TestRotateDefaultOverlapAndRecentCheck(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := &fakePortal{recent: true}
	env := cmdtest.New(t, p, nil)
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "rotate", "ci-deploy", "--yes"); err != nil {
		t.Fatal(err)
	}
	if _, sent := p.rotated["overlapHours"]; sent {
		t.Fatalf("overlapHours sent without --overlap: %v", p.rotated)
	}
	if !strings.Contains(env.Out.String(), secret) || !strings.Contains(env.Out.String(), "works until") {
		t.Fatalf("rotate must show the secret and when the old one ends:\n%s", env.Out)
	}
	p.recent = false
	err := env.Run(NewCmd, "rotate", "ci-deploy", "--yes")
	if err == nil || err.Code != "recent_login_required" || !strings.Contains(err.Hint, "hsulab auth verify") {
		t.Fatalf("got %+v", err)
	}
}

func TestRevokePrevious(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := &fakePortal{}
	env := cmdtest.New(t, p, nil)
	env.Factory.Now = func() time.Time { return time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC) }
	if err := env.Run(NewCmd, "revoke-previous", "ci-deploy", "--yes"); err == nil || err.Code != "no_previous_secret" {
		t.Fatalf("no old secret: %v", err)
	}
	p.previous = "2026-12-07T00:00:00Z"
	if err := env.Run(NewCmd, "revoke-previous", "ci-deploy"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("revoke-previous asks first: %v", err)
	}
	if err := env.Run(NewCmd, "revoke-previous", "ci-deploy", "--yes"); err != nil {
		t.Fatal(err)
	}
	if p.revokedPrev != 1 {
		t.Fatalf("revoke-previous calls %d", p.revokedPrev)
	}
}

func TestParseDays(t *testing.T) {
	for in, want := range map[string]int{"90": 90, "90d": 90, "12w": 84, "1y": 365, "30D": 30} {
		if got, err := parseDays(in); err != nil || got != want {
			t.Errorf("%q: %d %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "0", "-1d", "1m", "x"} {
		if _, err := parseDays(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// HSULAB_TOKEN: the Portal gets the API token as the bearer, with no sign-in; auth status says which credential
// is in use; token management, the website API and sign-in steps explain that they need the session.
func TestEnvTokenIsTheBearer(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := &fakePortal{}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	env := cmdtest.New(t, p, nil)
	t.Setenv("HSULAB_PORTAL", srv.URL)
	t.Setenv(cmdutil.TokenEnv, envSecret)
	env.Factory.HTTP = srv.Client
	if err := env.Run(authcmd.NewCmd, "status"); err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	if err := json.Unmarshal(env.Out.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["credential"] != "api_token" || status["apiToken"] != "hsp_envtok…" || status["account"].(map[string]any)["username"] != "ada" {
		t.Fatalf("status %s", env.Out)
	}
	if strings.Contains(env.Out.String(), envSecret) {
		t.Fatal("status must not print the whole token")
	}
	if last := p.bearers[len(p.bearers)-1]; last != "GET /api/v1/me "+envSecret {
		t.Fatalf("bearer %q", last)
	}

	// Token management needs the session; nothing is sent.
	sent := len(p.bearers)
	err := env.Run(NewCmd, "list")
	if err == nil || err.Code != "session_required" || !strings.Contains(err.Hint, "unset HSULAB_TOKEN") {
		t.Fatalf("token list with HSULAB_TOKEN: %+v", err)
	}
	if len(p.bearers) != sent {
		t.Fatal("nothing may be sent")
	}
	// Signing in again from a script is refused instead of opening a browser.
	if err := env.Run(authcmd.NewCmd, "verify"); err == nil || err.Code != "session_required" {
		t.Fatalf("verify: %+v", err)
	}
	if err := authcmd.EnsureSignedIn(t.Context(), env.Factory); err == nil || clierr.AsError(err).Code != "session_required" {
		t.Fatalf("EnsureSignedIn: %v", err)
	}
	// The website API takes only the session.
	if _, err := env.Factory.Site(); err == nil || clierr.AsError(err).Code != "session_required" {
		t.Fatalf("Site: %v", err)
	}
}

func TestEnvTokenProblems(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := &fakePortal{}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	env := cmdtest.New(t, p, nil)
	t.Setenv("HSULAB_PORTAL", srv.URL)
	env.Factory.HTTP = srv.Client

	t.Setenv(cmdutil.TokenEnv, "eyJhbGciOi.not-an-api-token")
	if err := env.Run(authcmd.NewCmd, "status"); err == nil || err.Code != "bad_api_token" || err.Exit != clierr.ExitUsage {
		t.Fatalf("a non-hsp value: %+v", err)
	}
	t.Setenv(cmdutil.TokenEnv, "hsp_revoked000000000")
	if err := env.Run(authcmd.NewCmd, "status"); err == nil || err.Code != "api_token_rejected" || err.Exit != clierr.ExitAuth {
		t.Fatalf("a refused token: %+v", err)
	}
	// An endpoint that refuses API tokens explains why (here: an hsp_ bearer that slipped past the CLI's check).
	t.Setenv(cmdutil.TokenEnv, envSecret)
	c, err := env.Factory.Portal()
	if err != nil {
		t.Fatal(err)
	}
	err = c.Do(t.Context(), apiRequest(mePath), nil)
	if e := clierr.AsError(err); e.Code != "api_token_not_allowed" || e.Exit != clierr.ExitAuth || !strings.Contains(e.Hint, "hsulab auth login") {
		t.Fatalf("api_token_not_allowed: %+v", e)
	}
}

func apiRequest(path string) api.Request { return api.Request{Method: http.MethodGet, Path: path} }
