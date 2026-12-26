package application

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

const (
	wikiID     = "11111111-1111-4111-8111-111111111111"
	grafanaID  = "22222222-2222-4222-8222-222222222222"
	notebookID = "33333333-3333-4333-8333-333333333333"
	routeID    = "44444444-4444-4444-8444-444444444444"
	machineID  = "55555555-5555-4555-8555-555555555555"
	adaID      = "66666666-6666-4666-8666-666666666666"
	linkA      = "77777777-7777-4777-8777-777777777777"
	linkB      = "88888888-8888-4888-8888-888888888888"
	tokenID    = "99999999-9999-4999-8999-999999999999"
	ssoID      = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	adminRole  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

const adminOwner = `{"kind":"role","id":"` + adminRole + `","key":"admin","name":"管理員"}`

type call struct {
	method, path, query, contentType, ifMatch string
	body                                      map[string]any
	raw                                       []byte
}

// fakePortal answers by "METHOD path" and records every request. Connect is served under /connect.
type fakePortal struct {
	mu      sync.Mutex
	calls   []call
	answers map[string]func(w http.ResponseWriter, c call)
}

func (p *fakePortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	c := call{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, contentType: r.Header.Get("Content-Type"), ifMatch: r.Header.Get("If-Match"), raw: raw}
	_ = json.Unmarshal(raw, &c.body)
	p.calls = append(p.calls, c)
	w.Header().Set("Content-Type", "application/json")
	if answer, ok := p.answers[r.Method+" "+r.URL.Path]; ok {
		answer(w, c)
		return
	}
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, `{"error":"not_found"}`)
}

func (p *fakePortal) sent(method, path string) []call {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []call
	for _, c := range p.calls {
		if c.method == method && c.path == path {
			out = append(out, c)
		}
	}
	return out
}

func reply(body string) func(http.ResponseWriter, call) {
	return func(w http.ResponseWriter, _ call) { _, _ = io.WriteString(w, body) }
}

const appsJSON = `[
 {"id":"` + wikiID + `","slug":"wiki","name":"Wiki","type":"BOOKMARK","url":"https://wiki.example.org","enabled":true,"listed":true,
  "roles":["member"],"directoryRoles":["member"],"category":"文件","description":"","sortOrder":0,"oidcClientId":null,"links":[],"linkable":true,
  "managedBy":null,"owner":{"kind":"person","id":"` + adaID + `","name":"Ada"},"iconId":null,"updatedAt":"2026-12-04T00:00:00Z"},
 {"id":"` + grafanaID + `","slug":"grafana","name":"Grafana","type":"OIDC","url":"https://grafana.apps.hsulab.net","enabled":true,"listed":true,
  "roles":["member"],"directoryRoles":["member"],"category":"監控","description":"","sortOrder":0,"oidcClientId":"hsulab-grafana","links":[],"linkable":true,
  "managedBy":null,"owner":` + adminOwner + `,"mine":true,"iconId":"` + tokenID + `","updatedAt":"2026-12-04T00:00:00Z"},
 {"id":"` + notebookID + `","slug":"notebook","name":"Notebook","type":"FORWARD_AUTH","url":"https://notebook.apps.hsulab.net","enabled":true,"listed":true,
  "roles":[],"directoryRoles":[],"category":"計算","description":"","sortOrder":0,"oidcClientId":null,"links":[],"linkable":true,
  "managedBy":"app-route","owner":` + adminOwner + `,"mine":true,"iconId":null,"ssoApplicationId":"` + ssoID + `","updatedAt":"2026-12-04T00:00:00Z"},
 {"id":"` + ssoID + `","slug":"notebook-sso","name":"Notebook sign-in","type":"OIDC","url":"https://notebook.apps.hsulab.net","enabled":true,"listed":false,
  "roles":[],"directoryRoles":[],"category":"計算","description":"","sortOrder":0,"oidcClientId":"hsulab-notebook","links":[],"linkable":false,
  "managedBy":null,"owner":` + adminOwner + `,"mine":true,"iconId":null,"routeApplicationId":"` + notebookID + `","updatedAt":"2026-12-04T00:00:00Z"}]`

const routeJSON = `{"id":"` + routeID + `","applicationId":"` + notebookID + `","name":"Notebook","hostname":"notebook.apps.hsulab.net","hostnameLabel":"notebook",
 "ingress":"WAN","upstream":null,"machine":{"machineId":"` + machineID + `","service":"jupyter","mode":"AUTO","directCandidate":null},
 "enabled":true,"access":"SSO","accessPolicy":{"mode":"SIGN_IN","members":{"enabled":true,"rolesOnly":false},"externals":{"enabled":false}},
 "accessRoles":[],"sourceAllowlist":[],"listed":true,"directoryRoles":[],"category":"計算","rules":[],"tokenHeader":null,"revision":3,
 "lease":null,"updatedAt":"2026-12-04T00:00:00Z"}`

const overviewJSON = `{"routes":[` + routeJSON + `],"networks":[],"gateways":[],"suffix":"apps.hsulab.net","internalSuffix":"int.hsulab.net",
 "allowAnyUpstream":false,"roles":[]}`

func newFake() *fakePortal {
	return &fakePortal{answers: map[string]func(http.ResponseWriter, call){
		"GET " + appsPath:                  reply(appsJSON),
		"GET /api/v1/admin/app-routes":     reply(overviewJSON),
		"PATCH " + appsPath + "/" + wikiID: reply(`{}`),
	}}
}

func TestCreateBookmarkAndSSO(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newFake()
	p.answers["POST "+appsPath] = func(w http.ResponseWriter, c call) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"`+wikiID+`","slug":"`+c.body["slug"].(string)+`","name":"x","type":"BOOKMARK","url":"u","category":"c","description":""}`)
	}
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "create", "--kind", "bookmark", "--slug", "wiki", "--name", "Wiki", "--url", "https://wiki.example.org",
		"--category", "文件", "--role", "member", "--listed=false"); err != nil {
		t.Fatal(err)
	}
	sent := p.sent("POST", appsPath)[0].body
	if sent["type"] != "BOOKMARK" || sent["category"] != "文件" || sent["protocolSettings"] != nil {
		t.Fatalf("bookmark body: %v", sent)
	}
	if patch := p.sent("PATCH", appsPath+"/"+wikiID); len(patch) != 1 || patch[0].body["listed"] != false {
		t.Fatalf("--listed=false must follow the create: %v", patch)
	}

	if err := env.Run(NewCmd, "create", "--kind", "sso", "--protocol", "oidc", "--slug", "grafana", "--name", "Grafana",
		"--url", "https://grafana.apps.hsulab.net", "--category", "監控", "--role", "member",
		"--redirect-uri", "https://grafana.apps.hsulab.net/login/generic_oauth", "--fresh-strong-auth"); err != nil {
		t.Fatal(err)
	}
	sso := p.sent("POST", appsPath)[1].body
	settings, _ := sso["protocolSettings"].(map[string]any)
	if sso["type"] != "OIDC" || settings["type"] != "OIDC" || settings["freshStrongAuth"] != true || settings["redirectUris"].([]any)[0] != "https://grafana.apps.hsulab.net/login/generic_oauth" {
		t.Fatalf("sso body: %v", sso)
	}

	// Flags of another kind are refused before anything is sent.
	before := len(p.calls)
	for _, args := range [][]string{
		{"create", "--kind", "sso", "--protocol", "oidc", "--slug", "a", "--name", "A", "--url", "https://a", "--category", "c", "--role", "member", "--fresh-strong-auth"},
		{"create", "--kind", "sso", "--protocol", "saml", "--slug", "a", "--name", "A", "--url", "https://a", "--category", "c", "--role", "member", "--fresh-strong-auth"},
		{"create", "--kind", "bookmark", "--slug", "a", "--name", "A", "--url", "https://a", "--category", "c", "--role", "member", "--upstream", "10.0.0.1:80"},
		{"create", "--kind", "bookmark", "--slug", "a", "--name", "A", "--url", "https://a", "--category", "c", "--role", "member", "--redirect-uri", "https://a/cb"},
		{"create", "--kind", "sso", "--slug", "a", "--name", "A", "--url", "https://a", "--category", "c", "--role", "member"},
		{"create", "--kind", "sso", "--protocol", "saml", "--slug", "a", "--name", "A", "--url", "https://a", "--category", "c", "--role", "member", "--redirect-uri", "https://a/cb"},
		{"create", "--kind", "hosted", "--via", "direct", "--name", "A", "--slug", "a", "--upstream", "10.0.0.1:80", "--url", "https://a"},
		{"create", "--slug", "a", "--name", "A"},
		{"create", "--kind", "toaster", "--name", "A"},
	} {
		if err := env.Run(NewCmd, args...); err == nil || err.Exit != clierr.ExitUsage {
			t.Errorf("%v: want a usage error, got %v", args, err)
		}
	}
	if len(p.calls) != before {
		t.Fatal("a refused command must not call the Portal")
	}
}

func TestSetOIDCFreshStrongAuth(t *testing.T) {
	path := appsPath + "/" + grafanaID + "/sso"
	for _, tc := range []struct {
		flag string
		want any
	}{
		{"", nil},
		{"--fresh-strong-auth", true},
		{"--fresh-strong-auth=false", false},
	} {
		p := newFake()
		p.answers["GET "+path] = reply(`{"version":1,"settings":{"type":"OIDC","freshStrongAuth":true}}`)
		p.answers["PUT "+path] = reply(`{"version":2}`)
		args := []string{"sso", "set-oidc", "grafana", "--redirect-uri", "https://grafana.apps.hsulab.net/cb"}
		if tc.flag != "" {
			args = append(args, tc.flag)
		}
		if err := cmdtest.New(t, p, nil).Run(NewCmd, args...); err != nil {
			t.Fatal(err)
		}
		settings := p.sent("PUT", path)[0].body["settings"].(map[string]any)
		if got, ok := settings["freshStrongAuth"]; ok != (tc.want != nil) || got != tc.want {
			t.Fatalf("flag %q sent %v", tc.flag, settings)
		}
	}
}

func TestCreateHostedDirectAndConnect(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newFake()
	p.answers["POST /api/v1/admin/app-routes"] = func(w http.ResponseWriter, c call) {
		_, _ = io.WriteString(w, strings.Replace(routeJSON, `"revision":3`, `"revision":1,"receipt":{"configVersion":9}`, 1))
	}
	p.answers["PATCH "+appsPath+"/"+notebookID] = reply(`{}`)
	p.answers["POST /api/v1/me/connect-token"] = reply(`{"access_token":"ct","expires_in":300}`)
	p.answers["GET /connect/machines/by-name"] = reply(`{"id":"` + machineID + `"}`)
	p.answers["GET /connect/machines/"+machineID] = reply(`{"id":"` + machineID + `","name":"gpu-01","services":[{"name":"jupyter","port":8888,"protocol":"http","publicRoute":true,"routes":[],"users":1,"mounted":null}]}`)
	env := cmdtest.New(t, p, nil)

	if err := env.Run(NewCmd, "create", "--kind", "hosted", "--via", "direct", "--slug", "notebook", "--name", "Notebook",
		"--upstream", "10.70.20.15:8888", "--description", "Jupyter", "--access", "roles", "--role", "member"); err != nil {
		t.Fatal(err)
	}
	direct := p.sent("POST", "/api/v1/admin/app-routes")[0].body
	upstream, _ := direct["upstream"].(map[string]any)
	if direct["zone"] != "MEMBER" {
		t.Fatalf("the default zone is the caller's own (member) for everyone: %v", direct["zone"])
	}
	if direct["hostnameLabel"] != "notebook" || upstream["host"] != "10.70.20.15" || upstream["port"] != float64(8888) || direct["machine"] != nil {
		t.Fatalf("direct body: %v", direct)
	}
	if patch := p.sent("PATCH", appsPath+"/"+notebookID); len(patch) != 1 || patch[0].body["description"] != "Jupyter" {
		t.Fatalf("description goes to the route's app: %v", patch)
	}

	// Infrastructure is public only: an explicit --ingress internal is refused, not overridden.
	err := env.Run(NewCmd, "create", "--kind", "hosted", "--via", "direct", "--slug", "dns", "--name", "DNS",
		"--upstream", "10.70.20.15:80", "--zone", "infra", "--ingress", "internal")
	if err == nil || err.Exit != clierr.ExitUsage || len(p.sent("POST", "/api/v1/admin/app-routes")) != 1 {
		t.Fatalf("--zone infra --ingress internal: %v", err)
	}

	t.Setenv("HSULAB_CONNECT", portalURL(t, env)+"/connect")
	if err := env.Run(NewCmd, "create", "--kind", "hosted", "--via", "connect", "--slug", "lab-gpu", "--name", "GPU",
		"--machine", "gpu-01", "--service", "jupyter"); err != nil {
		t.Fatal(err)
	}
	viaConnect := p.sent("POST", "/api/v1/admin/app-routes")[1].body
	machine, _ := viaConnect["machine"].(map[string]any)
	if viaConnect["upstream"] != nil || machine["machineId"] != machineID || machine["service"] != "jupyter" || machine["mode"] != "AUTO" {
		t.Fatalf("connect body: %v", viaConnect)
	}
	err = env.Run(NewCmd, "create", "--kind", "hosted", "--via", "connect", "--slug", "lab-gpu", "--name", "GPU",
		"--machine", "gpu-01", "--service", "ssh")
	if err == nil || err.Code != "service_not_found" || !strings.Contains(err.Hint, "jupyter") {
		t.Fatalf("unknown service: %v", err)
	}
	if n := len(p.sent("POST", "/api/v1/admin/app-routes")); n != 2 {
		t.Fatalf("an unknown service must not create a route (%d creates)", n)
	}
}

func portalURL(t *testing.T, env *cmdtest.Env) string {
	t.Helper()
	cfg, err := env.Factory.Portal()
	if err != nil {
		t.Fatal(err)
	}
	return cfg.BaseURL
}

func TestListOneEntryPerApp(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newFake()
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "list"); err != nil {
		t.Fatal(err)
	}
	var views []map[string]any
	if err := json.Unmarshal(env.Out.Bytes(), &views); err != nil {
		t.Fatal(err)
	}
	slugs := []string{}
	for _, v := range views {
		slugs = append(slugs, v["slug"].(string))
		if v["slug"] == "notebook" {
			if in, _ := v["signIn"].(map[string]any); in["slug"] != "notebook-sso" || in["kind"] != "sso/oidc" {
				t.Fatalf("notebook's sign-in app: %v", v["signIn"])
			}
		}
	}
	if strings.Join(slugs, ",") != "wiki,grafana,notebook" {
		t.Fatalf("the route's sign-in app is folded into its entry: %v", slugs)
	}
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "list"); err != nil {
		t.Fatal(err)
	}
	out := env.Out.String()
	if !strings.Contains(out, "SIGN-IN") || !strings.Contains(out, "notebook-sso") || !strings.Contains(out, "role 管理員 (admin)") {
		t.Fatalf("table:\n%s", out)
	}
	// --kind filters before folding: a linked sign-in app is an SSO app.
	env.Factory.Output.Format = "json"
	if err := env.Run(NewCmd, "list", "--kind", "sso"); err != nil {
		t.Fatal(err)
	}
	if out := env.Out.String(); !strings.Contains(out, `"slug": "notebook-sso"`) || !strings.Contains(out, `"slug": "grafana"`) {
		t.Fatalf("--kind sso keeps the linked sign-in app:\n%s", out)
	}
	// A disabled sign-in app shows as disabled.
	p.answers["GET "+appsPath] = reply(strings.Replace(appsJSON, `"slug":"notebook-sso","name":"Notebook sign-in","type":"OIDC","url":"https://notebook.apps.hsulab.net","enabled":true`,
		`"slug":"notebook-sso","name":"Notebook sign-in","type":"OIDC","url":"https://notebook.apps.hsulab.net","enabled":false`, 1))
	if err := env.Run(NewCmd, "list", "--kind", "hosted"); err != nil {
		t.Fatal(err)
	}
	if out := env.Out.String(); !strings.Contains(out, `"enabled": false`) || !strings.Contains(out, `"slug": "notebook-sso"`) {
		t.Fatalf("signIn.enabled:\n%s", out)
	}
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "list"); err != nil {
		t.Fatal(err)
	}
	if out := env.Out.String(); !strings.Contains(out, "notebook-sso (disabled)") {
		t.Fatalf("disabled sign-in app in the table:\n%s", out)
	}
	p.answers["GET "+appsPath] = reply(appsJSON)
	// --mine is the Portal's definition: ?owner=me.
	env.Factory.Output.Format = "json"
	if err := env.Run(NewCmd, "list", "--mine"); err != nil {
		t.Fatal(err)
	}
	if got := p.sent("GET", appsPath); got[len(got)-1].query != "owner=me" {
		t.Fatalf("--mine query: %+v", got[len(got)-1])
	}
	// The sign-in app is still found by its own slug, and says which entry it belongs to.
	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "get", "notebook-sso"); err != nil {
		t.Fatal(err)
	}
	if out := env.Out.String(); !strings.Contains(out, "Part of") || !strings.Contains(out, "notebook") {
		t.Fatalf("get sign-in app:\n%s", out)
	}
}

func TestListShowsKinds(t *testing.T) {
	p := newFake()
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "list", "--kind", "hosted"); err != nil {
		t.Fatal(err)
	}
	var views []map[string]any
	if err := json.Unmarshal(env.Out.Bytes(), &views); err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 || views[0]["slug"] != "notebook" || views[0]["kind"] != "hosted" || views[0]["via"] != "connect" {
		t.Fatalf("hosted list: %s", env.Out.String())
	}
}

const teamID = "7b0e2c1d-3a4b-4c5d-8e6f-7a8b9c0d1e2f"

func TestOwnerHandOff(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newFake()
	p.answers["GET "+appsPath+"/"+wikiID+"/owner-candidates"] = reply(`{"people":[{"id":"` + adaID + `","name":"Ada","username":"ada"}],
	 "roles":[{"id":"` + adminRole + `","key":"admin","name":"管理員","members":2},{"id":"` + teamID + `","key":"team:0a1b2c3d","name":"影像組","members":3}]}`)
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "owner", "set", "wiki", "--person", "ada"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("without a terminal it must ask for --yes: %v", err)
	}
	if err := env.Run(NewCmd, "owner", "set", "wiki", "--person", "ada", "--role", "影像組", "--yes"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("two owners at once must be a usage error: %v", err)
	}
	if err := env.Run(NewCmd, "owner", "set", "wiki", "--person", "ada", "--yes"); err != nil {
		t.Fatal(err)
	}
	owner := func(i int) map[string]any {
		patch := p.sent("PATCH", appsPath+"/"+wikiID)
		if len(patch) <= i {
			t.Fatalf("PATCH %d not sent: %v", i, patch)
		}
		o, _ := patch[i].body["owner"].(map[string]any)
		if _, legacy := patch[i].body["ownerId"]; legacy {
			t.Fatal("ownerId is gone from the API")
		}
		return o
	}
	if o := owner(0); o["personId"] != adaID {
		t.Fatalf("person hand-off: %v", o)
	}
	if err := env.Run(NewCmd, "owner", "set", "wiki", "--person", "bob", "--yes"); err == nil || err.Exit != clierr.ExitNotFound {
		t.Fatalf("someone who is not a candidate: %v", err)
	}
	for i, ref := range []string{"team:0a1b2c3d", "影像組"} {
		if err := env.Run(NewCmd, "owner", "set", "wiki", "--role", ref, "--yes"); err != nil {
			t.Fatal(err)
		}
		if o := owner(1 + i); o["roleId"] != teamID {
			t.Fatalf("role hand-off by %s: %v", ref, o)
		}
	}
	if err := env.Run(NewCmd, "owner", "set", "wiki", "--role", "team:ffffffff", "--yes"); err == nil || err.Exit != clierr.ExitNotFound {
		t.Fatalf("a role that is not a candidate: %v", err)
	}
	// There is no "no owner": --none is gone, and an owner flag is required.
	if err := env.Run(NewCmd, "owner", "set", "wiki", "--none", "--yes"); err == nil {
		t.Fatal("--none must not exist")
	}
	if err := env.Run(NewCmd, "owner", "set", "wiki", "--yes"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("no owner given: %v", err)
	}
	if err := env.Run(NewCmd, "owner", "set", "wiki", "--role", "管理員", "--yes"); err != nil {
		t.Fatal(err)
	}
	if o := owner(3); o["roleId"] != adminRole {
		t.Fatalf("admin role hand-off: %v", o)
	}
	if patch := p.sent("PATCH", appsPath+"/"+wikiID); len(patch) != 4 {
		t.Fatalf("refused flags must not send: %v", patch)
	}
	p.answers["PATCH "+appsPath+"/"+wikiID] = func(w http.ResponseWriter, _ call) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"role_not_held"}`))
	}
	err := env.Run(NewCmd, "owner", "set", "wiki", "--role", "影像組", "--yes")
	if err == nil || err.Code != "role_not_held" || !strings.Contains(err.Hint, "team role you hold") {
		t.Fatalf("role_not_held must explain itself: %+v", err)
	}
}

func TestOwnerText(t *testing.T) {
	defer i18n.Set(i18n.English)()
	var person, role portal.AppOwner
	_ = person.UnmarshalJSON([]byte(`{"kind":"person","id":"` + adaID + `","name":"Ada"}`))
	_ = role.UnmarshalJSON([]byte(`{"kind":"role","id":"` + teamID + `","key":"team:0a1b2c3d","name":"影像組"}`))
	if ownerText(person) != "Ada" || ownerText(role) != "role 影像組 (team:0a1b2c3d)" {
		t.Fatalf("%q %q", ownerText(person), ownerText(role))
	}
}

// placeable answers the position endpoint for every test app.
func placeable(p *fakePortal) {
	for _, id := range []string{wikiID, grafanaID, notebookID} {
		p.answers["PUT "+appsPath+"/"+id+"/position"] = reply(`{"after":null}`)
		if _, set := p.answers["PATCH "+appsPath+"/"+id]; !set {
			p.answers["PATCH "+appsPath+"/"+id] = reply(`{}`)
		}
	}
}

func TestOrderReportsWhatMovedOnFailure(t *testing.T) {
	p := newFake()
	placeable(p)
	p.answers["PATCH "+appsPath+"/"+grafanaID] = func(w http.ResponseWriter, _ call) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"forbidden"}`)
	}
	env := cmdtest.New(t, p, nil)
	err := env.Run(NewCmd, "order", "--category", "常用", "wiki", "grafana", "notebook")
	if err == nil || err.Exit != clierr.ExitForbidden {
		t.Fatalf("want the failure's exit status, got %v", err)
	}
	var result orderResult
	if jerr := json.Unmarshal(env.Out.Bytes(), &result); jerr != nil {
		t.Fatal(jerr)
	}
	if len(result.Moved) != 1 || result.Moved[0].Slug != "wiki" || result.Failed.Slug != "grafana" || len(result.Pending) != 1 {
		t.Fatalf("result: %+v", result)
	}
	if patch := p.sent("PATCH", appsPath+"/"+wikiID); len(patch) != 1 || patch[0].body["category"] != "常用" {
		t.Fatalf("category move: %v", patch)
	}
	if put := p.sent("PUT", appsPath+"/"+wikiID+"/position"); len(put) != 1 || put[0].body["after"] != nil {
		t.Fatalf("the first app goes first in its section: %v", put)
	}
	if len(p.sent("PATCH", appsPath+"/"+notebookID)) != 0 || len(p.sent("PUT", appsPath+"/"+notebookID+"/position")) != 0 {
		t.Fatal("it must stop at the first failure")
	}
}

func TestOrderPlacesEachAfterThePrevious(t *testing.T) {
	p := newFake()
	placeable(p)
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "order", "--category", "常用", "wiki", "grafana", "notebook"); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ id, after string }{{grafanaID, wikiID}, {notebookID, grafanaID}} {
		put := p.sent("PUT", appsPath+"/"+step.id+"/position")
		if len(put) != 1 || put[0].body["after"] != step.after {
			t.Fatalf("%s: %v", step.id, put)
		}
	}
}

func TestIconAndLinks(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newFake()
	p.answers["POST "+appsPath+"/"+grafanaID+"/icon"] = reply(`{"ok":true,"iconId":"` + linkA + `"}`)
	p.answers["GET "+appsPath+"/"+grafanaID+"/links"] = reply(`[{"id":"` + linkA + `","label":"文件","url":"https://d","roles":[]},{"id":"` + linkB + `","label":"管理","url":"https://a","roles":["admin"]}]`)
	p.answers["PUT "+appsPath+"/"+grafanaID+"/links/order"] = reply(`[]`)
	env := cmdtest.New(t, p, nil)
	dir := t.TempDir()
	png := filepath.Join(dir, "icon.png")
	if err := os.WriteFile(png, []byte("\x89PNG\r\n\x1a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := env.Run(NewCmd, "icon", "set", "grafana", png); err != nil {
		t.Fatal(err)
	}
	upload := p.sent("POST", appsPath+"/"+grafanaID+"/icon")[0]
	if upload.contentType != "image/png" || upload.ifMatch != tokenID || string(upload.raw) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("upload: %+v", upload)
	}
	svg := filepath.Join(dir, "icon.svg")
	_ = os.WriteFile(svg, []byte("<svg/>"), 0o600)
	if err := env.Run(NewCmd, "icon", "set", "grafana", svg); err == nil || err.Code != "unsupported_icon" {
		t.Fatalf("svg: %v", err)
	}
	if err := env.Run(NewCmd, "links", "order", "grafana", "管理"); err != nil {
		t.Fatal(err)
	}
	ids := p.sent("PUT", appsPath+"/"+grafanaID+"/links/order")[0].body["ids"].([]any)
	if len(ids) != 2 || ids[0] != linkB || ids[1] != linkA {
		t.Fatalf("order keeps the unnamed links after the named ones: %v", ids)
	}
}

func TestTokens(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newFake()
	list := `{"items":[{"id":"` + tokenID + `","name":"backup","prefix":"hsl_ab","kind":"PERSONAL","scopes":["GATEWAY"],"routes":[],"createdAt":"2026-12-04T00:00:00Z",
	 "expiresAt":null,"lastUsedAt":null,"revokedAt":null,"rotatedAt":null,"previousValidUntil":null,"rateLimit":null,"directoryRateLimit":null,"useCount":0,"owner":null}],
	 "routes":[{"id":"` + routeID + `","hostname":"notebook.apps.hsulab.net","name":"Notebook"}]}`
	created := `{"token":"hsl_secret","item":{"id":"` + tokenID + `","name":"backup","prefix":"hsl_ab","kind":"PERSONAL","scopes":["GATEWAY"],"routes":[],"createdAt":"2026-12-04T00:00:00Z",
	 "expiresAt":null,"lastUsedAt":null,"revokedAt":null,"rotatedAt":null,"previousValidUntil":null,"rateLimit":null,"directoryRateLimit":null,"useCount":0,"owner":null}}`
	p.answers["GET /api/v1/me/access-tokens"] = reply(list)
	p.answers["POST /api/v1/me/access-tokens"] = reply(created)
	p.answers["GET /api/v1/admin/access-tokens"] = reply(list)
	p.answers["POST /api/v1/admin/access-tokens/"+tokenID+"/rotate"] = reply(created)
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "token", "create", "--name", "backup", "--route", "notebook", "--expires", "720h"); err != nil {
		t.Fatal(err)
	}
	body := p.sent("POST", "/api/v1/me/access-tokens")[0].body
	if body["routeIds"].([]any)[0] != routeID || body["expiresAt"] == nil || body["scopes"] != nil {
		t.Fatalf("personal token: %v", body)
	}
	if !strings.Contains(env.Out.String(), "hsl_secret") {
		t.Fatal("the secret is printed once")
	}
	if err := env.Run(NewCmd, "token", "create", "--name", "x", "--route", "notebook", "--scope", "directory"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("--scope without --admin: %v", err)
	}
	if err := env.Run(NewCmd, "token", "rotate", "backup", "--yes"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("rotate needs --admin: %v", err)
	}
	if err := env.Run(NewCmd, "token", "rotate", "backup", "--admin", "--yes"); err != nil {
		t.Fatal(err)
	}
	if len(p.sent("POST", "/api/v1/admin/access-tokens/"+tokenID+"/rotate")) != 1 {
		t.Fatal("rotate not sent")
	}
}
