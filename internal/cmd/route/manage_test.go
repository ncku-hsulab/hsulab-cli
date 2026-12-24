package route

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

const (
	connectRouteID = "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a1001"
	connectAppID   = "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a1002"
	networkID      = "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a1003"
	serviceTokenID = "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a1004"
)

type recorded struct {
	method, query string
	body          map[string]any
}

// manageFake serves one Connect route (no upstream) and records requests by path.
type manageFake struct {
	mu      sync.Mutex
	calls   map[string][]recorded
	answers map[string]string
	status  map[string]int
}

func (p *manageFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := r.Method + " " + r.URL.Path
	rec := recorded{method: r.Method, query: r.URL.RawQuery}
	raw, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(raw, &rec.body)
	p.calls[key] = append(p.calls[key], rec)
	w.Header().Set("Content-Type", "application/json")
	if s, ok := p.status[key]; ok {
		w.WriteHeader(s)
	}
	if a, ok := p.answers[key+"?"+r.URL.RawQuery]; ok {
		_, _ = io.WriteString(w, a)
		return
	}
	if a, ok := p.answers[key]; ok {
		_, _ = io.WriteString(w, a)
		return
	}
	_, _ = io.WriteString(w, `{"ok":true}`)
}

const connectRoute = `{"id":"` + connectRouteID + `","applicationId":"` + connectAppID + `","name":"GPU","hostname":"gpu.apps.hsulab.net",
 "hostnameLabel":"gpu","revision":5,"access":"SSO","accessRoles":[],"ingress":"WAN","rules":[],"sourceAllowlist":[],"listed":false,
 "directoryRoles":[],"category":"x","enabled":true,"tokenHeader":null,"lease":null,"updatedAt":"2026-12-04T00:00:00Z",
 "accessPolicy":{"mode":"SIGN_IN","members":{"enabled":true,"rolesOnly":false},"externals":{"enabled":false}},
 "upstream":null,"machine":{"machineId":"0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a1009","service":"jupyter","mode":"AUTO","directCandidate":null}}`

func newManageFake() *manageFake {
	return &manageFake{calls: map[string][]recorded{}, status: map[string]int{}, answers: map[string]string{
		"GET " + basePath: `{"routes":[` + connectRoute + `],"networks":[{"id":"` + networkID + `","cidr":"10.70.20.0/24","label":"lab","routes":2}],
		  "gateways":[],"suffix":"apps.hsulab.net","internalSuffix":"int.hsulab.net"}`,
		"GET /api/v1/admin/apps": `[{"id":"` + connectAppID + `","slug":"lab-gpu"}]`,
	}}
}

func (p *manageFake) sent(key string) []recorded {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls[key]
}

func TestConnectRouteByAppSlugAndNoUpstream(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newManageFake()
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "get", "lab-gpu"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(env.Out.String(), connectRouteID) {
		t.Fatalf("the app slug must find its route: %s", env.Out.String())
	}
	if err := env.Run(NewCmd, "update", "lab-gpu", "--upstream", "10.0.0.1:80"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("a Connect route has no upstream to change: %v", err)
	}
	if err := env.Run(NewCmd, "list"); err != nil {
		t.Fatal(err) // no panic on a route without an upstream
	}
	var overview portal.AppRoutesOverview
	if err := json.Unmarshal([]byte(p.answers["GET "+basePath]), &overview); err != nil {
		t.Fatal(err)
	}
	if got := UpstreamText(overview.Routes[0]); got != "connect:0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a1009/jupyter" || Via(overview.Routes[0]) != "connect" {
		t.Fatalf("UpstreamText: %q", got)
	}
}

func TestHistoryPagesAndRevertSendsTheRevision(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newManageFake()
	history := basePath + "/" + connectRouteID + "/history"
	rev := func(n int) string {
		return `{"revision":` + string(rune('0'+n)) + `,"createdAt":"2026-12-04T00:00:00Z","source":"CLI","changed":["access"],"actor":{"id":"` + connectAppID + `","name":"Ada"},"snapshot":null}`
	}
	p.answers["GET "+history+"?"] = `{"revisions":[` + rev(5) + `,` + rev(4) + `],"nextCursor":4}`
	p.answers["GET "+history+"?cursor=4"] = `{"revisions":[` + rev(3) + `,` + rev(2) + `],"nextCursor":null}`
	p.answers["POST "+basePath+"/"+connectRouteID+"/revert"] = strings.Replace(connectRoute, `"revision":5`, `"revision":6`, 1)
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "history", "lab-gpu", "--limit", "3"); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Revisions []map[string]any `json:"revisions"`
	}
	if err := json.Unmarshal(env.Out.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Revisions) != 3 || len(p.sent("GET "+history)) != 2 {
		t.Fatalf("limit 3 over two pages: %d revisions, %d requests", len(out.Revisions), len(p.sent("GET "+history)))
	}
	for limit, want := range map[string]bool{"1": true, "2": true, "3": true, "4": false, "20": false} {
		if err := env.Run(NewCmd, "history", "lab-gpu", "--limit", limit); err != nil {
			t.Fatal(err)
		}
		var cut struct{ More *bool }
		if err := json.Unmarshal(env.Out.Bytes(), &cut); err != nil {
			t.Fatal(err)
		}
		if cut.More == nil || *cut.More != want || strings.Contains(env.ErrOut.String(), "--limit") != want {
			t.Errorf("--limit %s: more %v, stderr %q", limit, cut.More, env.ErrOut)
		}
	}

	if err := env.Run(NewCmd, "revert", "lab-gpu", "--to", "5", "--yes"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("reverting to the current revision: %v", err)
	}
	if err := env.Run(NewCmd, "revert", "lab-gpu", "--to", "3"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("without a terminal revert asks for --yes: %v", err)
	}
	if err := env.Run(NewCmd, "revert", "lab-gpu", "--to", "3", "--yes"); err != nil {
		t.Fatal(err)
	}
	body := p.sent("POST " + basePath + "/" + connectRouteID + "/revert")[0].body
	if body["toRevision"] != float64(3) || body["expectedRevision"] != float64(5) {
		t.Fatalf("revert body: %v", body)
	}
}

func TestCheckSignOutAllAndExternalsSettings(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newManageFake()
	route := basePath + "/" + connectRouteID
	p.answers["POST "+route+"/access-preview"] = `{"outcome":"DENY","requirement":"sign in","reasons":["not signed in"],"audience":"ANY","identity":false,"rule":null,"subject":{"kind":"ANONYMOUS","name":null}}`
	p.answers["POST "+route+"/sessions/revoke"] = `{"ok":true,"members":3,"guests":1}`
	p.answers["GET "+route+"/externals"] = `{"counts":{"guests":0,"signedIn":0,"pending":0},"patterns":[],"settings":{"requestAccess":false,"maxSessionSeconds":2592000,
	  "defaultSessionSeconds":0,"nameMode":"OPTIONAL","welcomeText":"Hi","contactEmail":null,"defaultGrantDays":null}}`
	p.answers["PUT "+route+"/externals"] = p.answers["GET "+route+"/externals"]
	env := cmdtest.New(t, p, nil)

	if err := env.Run(NewCmd, "check", "lab-gpu", "--anonymous", "--email", "a@b.c"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("two subjects: %v", err)
	}
	if err := env.Run(NewCmd, "check", "lab-gpu", "--anonymous", "--path", "/api", "--method", "post"); err != nil {
		t.Fatal(err)
	}
	preview := p.sent("POST " + route + "/access-preview")[0].body
	if preview["path"] != "/api" || preview["method"] != "POST" || preview["who"].(map[string]any)["anonymous"] != true {
		t.Fatalf("preview body: %v", preview)
	}

	if err := env.Run(NewCmd, "sign-out-all", "lab-gpu", "--yes"); err != nil {
		t.Fatal(err)
	}
	if len(p.sent("POST "+route+"/sessions/revoke")) != 1 {
		t.Fatal("sign-out-all not sent")
	}

	if err := env.Run(NewCmd, "externals", "settings", "lab-gpu"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("nothing to change: %v", err)
	}
	if err := env.Run(NewCmd, "externals", "settings", "lab-gpu", "--request-access", "--max-session", "168h", "--contact", "lab@example.edu", "--name", "required"); err != nil {
		t.Fatal(err)
	}
	put := p.sent("PUT " + route + "/externals")[0].body
	if put["requestAccess"] != true || put["maxSessionSeconds"] != float64(604800) || put["contactEmail"] != "lab@example.edu" ||
		put["nameMode"] != "REQUIRED" || put["welcomeText"] != "Hi" || put["defaultGrantDays"] != nil {
		t.Fatalf("unchanged settings must be kept, changed ones replaced: %v", put)
	}
}

func TestServiceTokensAndNetworkImpact(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newManageFake()
	route := basePath + "/" + connectRouteID
	token := `{"id":"` + serviceTokenID + `","name":"ci","prefix":"hsl_ci","kind":"SERVICE","scopes":["GATEWAY"],"routes":[],"createdAt":"2026-12-04T00:00:00Z",
	  "expiresAt":null,"lastUsedAt":null,"revokedAt":null,"rotatedAt":null,"previousValidUntil":null,"rateLimit":null,"directoryRateLimit":null,"useCount":0,"owner":null}`
	p.answers["GET "+route+"/service-tokens"] = `{"items":[` + token + `]}`
	p.answers["POST "+route+"/service-tokens"] = `{"token":"hsl_ci_secret","item":` + token + `}`
	p.answers["GET "+basePath+"/networks/"+networkID+"/deletion"] = `{"network":{"id":"` + networkID + `","cidr":"10.70.20.0/24","label":"lab","routes":2},
	  "unserved":[{"id":"` + connectRouteID + `","hostname":"notebook.apps.hsulab.net"}],"relayed":[]}`
	env := cmdtest.New(t, p, nil)

	if err := env.Run(NewCmd, "tokens", "create", "lab-gpu", "--name", "ci", "--scope", "gateway,directory", "--rate-limit", "60"); err != nil {
		t.Fatal(err)
	}
	body := p.sent("POST " + route + "/service-tokens")[0].body
	if body["name"] != "ci" || len(body["scopes"].([]any)) != 2 || body["rateLimit"] != float64(60) || body["expiresAt"] != nil {
		t.Fatalf("create body: %v", body)
	}
	if !strings.Contains(env.Out.String(), "hsl_ci_secret") {
		t.Fatal("the secret is shown once")
	}
	if err := env.Run(NewCmd, "tokens", "revoke", "lab-gpu", "ci", "--yes"); err != nil {
		t.Fatal(err)
	}
	if len(p.sent("POST "+route+"/service-tokens/"+serviceTokenID+"/revoke")) != 1 {
		t.Fatal("revoke not sent")
	}
	if err := env.Run(NewCmd, "tokens", "create", "lab-gpu", "--name", "x", "--expires", "soon"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("bad --expires: %v", err)
	}

	if err := env.Run(NewCmd, "network", "remove", "10.70.20.0/24"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("removal asks first: %v", err)
	}
	if !strings.Contains(env.ErrOut.String(), "notebook.apps.hsulab.net stops working") {
		t.Fatalf("the impact is shown before asking: %s", env.ErrOut.String())
	}
	if len(p.sent("POST "+basePath+"/networks/"+networkID+"/delete")) != 0 {
		t.Fatal("nothing removed without confirmation")
	}
}
