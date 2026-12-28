package route

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

const guestID = "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a0001"

// fakeGuestsPortal serves one route and its external-people endpoints, recording each call.
type fakeGuestsPortal struct {
	mu    sync.Mutex
	calls []string
	body  map[string]map[string]any
}

func (p *fakeGuestsPortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	call := r.Method + " " + strings.TrimPrefix(r.URL.RequestURI(), basePath)
	p.calls = append(p.calls, call)
	if raw, _ := io.ReadAll(r.Body); len(raw) > 0 {
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		if p.body == nil {
			p.body = map[string]map[string]any{}
		}
		p.body[call] = body
	}
	w.Header().Set("Content-Type", "application/json")
	route := "/" + fakeRouteID
	switch {
	case call == "GET ":
		_, _ = io.WriteString(w, `{"routes":[{"id":"`+fakeRouteID+`","name":"Notebook","hostname":"notebook.apps.hsulab.net",
			"hostnameLabel":"notebook","revision":3,"access":"SSO","accessRoles":[],"ingress":"WAN","rules":[],
			"accessPolicy":{"mode":"SIGN_IN","members":{"enabled":true,"rolesOnly":false},"externals":{"enabled":false}},
			"upstream":{"host":"10.1.2.3","port":8080,"scheme":"http","insecure":false}}],"networks":[],"gateways":[]}`)
	case r.Method == http.MethodPatch && call == "PATCH "+route:
		_, _ = io.WriteString(w, `{"id":"`+fakeRouteID+`","hostname":"notebook.apps.hsulab.net","revision":4,"receipt":{"revision":4,"configVersion":9,"generation":2}}`)
	case strings.HasPrefix(call, "GET "+route+"/guests"):
		_, _ = io.WriteString(w, `{"items":[{"id":"`+guestID+`","email":"ada@example.edu","name":"Ada","status":"active","source":"invited",
			"expiresAt":null,"lastSignInAt":null,"sessions":2,"note":null,"createdAt":"2026-12-01T00:00:00Z"}]}`)
	case call == "POST "+route+"/guests":
		_, _ = io.WriteString(w, `{"added":["bob@example.edu"],"existing":["ada@example.edu"],"invalid":[],"members":["me@hsulab.net"]}`)
	case strings.HasPrefix(call, "GET "+route+"/access-requests"):
		_, _ = io.WriteString(w, `{"items":[{"id":"0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a0002","email":"cy@example.edu","name":null,"message":"for the course","createdAt":"2026-12-03T00:00:00Z"}]}`)
	case call == "GET "+route+"/externals":
		_, _ = io.WriteString(w, `{"counts":{"guests":1,"signedIn":1,"pending":1},"settings":{"nameMode":"OPTIONAL","defaultSessionSeconds":604800,"maxSessionSeconds":2592000,"requestAccess":true},
			"patterns":[{"id":"0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a0003","effect":"ALLOW","pattern":"*@ncku.edu.tw","broad":false,"note":null}]}`)
	case call == "POST "+route+"/externals/patterns":
		_, _ = io.WriteString(w, `{"counts":{"guests":1,"signedIn":1,"pending":1},"settings":{"nameMode":"OPTIONAL","defaultSessionSeconds":604800,"maxSessionSeconds":2592000,"requestAccess":true},"patterns":[]}`)
	default:
		_, _ = io.WriteString(w, `{"ok":true}`)
	}
}

func (p *fakeGuestsPortal) last() (string, map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	call := p.calls[len(p.calls)-1]
	return call, p.body[call]
}

func TestUpdateSendsTheAccessPolicy(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--member-id", "10000000-0000-4000-8000-000000000001"}, `{"externals":{"enabled":false},"members":{"enabled":true,"rolesOnly":true,"userIds":["10000000-0000-4000-8000-000000000001"]},"mode":"SIGN_IN"}`},
		{[]string{"--externals"}, `{"externals":{"enabled":true},"members":{"enabled":true,"rolesOnly":false},"mode":"SIGN_IN"}`},
		{[]string{"--access", "external"}, `{"externals":{"enabled":true},"members":{"enabled":false,"rolesOnly":false},"mode":"SIGN_IN"}`},
		{[]string{"--access", "roles", "--role", "member", "--externals"}, `{"externals":{"enabled":true},"members":{"enabled":true,"rolesOnly":true},"mode":"SIGN_IN"}`},
		{[]string{"--access", "public"}, `{"externals":{"enabled":false},"members":{"enabled":true,"rolesOnly":false},"mode":"PUBLIC"}`},
	}
	for _, c := range cases {
		p := &fakeGuestsPortal{}
		env := cmdtest.New(t, p, nil)
		if err := env.Run(NewCmd, append([]string{"update", "notebook"}, c.args...)...); err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		_, body := p.last()
		if _, legacy := body["access"]; legacy {
			t.Fatalf("%v: the legacy access field must not be sent with the policy: %v", c.args, body)
		}
		got, _ := json.Marshal(body["accessPolicy"])
		if string(got) != c.want {
			t.Fatalf("%v: policy %s, want %s", c.args, got, c.want)
		}
	}
	env := cmdtest.New(t, &fakeGuestsPortal{}, nil)
	if err := env.Run(NewCmd, "update", "notebook", "--access", "external", "--externals=false"); err == nil {
		t.Fatal("--access external with --externals=false must be refused")
	}
}

func TestExposeTurnsOnExternalsWithThePolicy(t *testing.T) {
	var input portal.AppRouteInput
	flags := accessFlags{access: "external", ingress: "wan"}
	if err := flags.apply(&input); err != nil {
		t.Fatal(err)
	}
	if input.Access != nil || input.AccessPolicy == nil || input.AccessPolicy.Members.Enabled || !input.AccessPolicy.Externals.Enabled {
		t.Fatalf("--access external: %+v %+v", input.Access, input.AccessPolicy)
	}
	input = portal.AppRouteInput{}
	flags = accessFlags{access: "sso", ingress: "wan"}
	if err := flags.apply(&input); err != nil || input.Access == nil || input.AccessPolicy != nil {
		t.Fatalf("without externals the legacy field stays: %v %+v", err, input)
	}
}

func TestRuleAudience(t *testing.T) {
	rules, err := parseRules([]string{"/admin=sso@members", "/share=sso@externals", "/api=token"})
	if err != nil {
		t.Fatal(err)
	}
	if *rules[0].Audience != portal.AppRouteRuleAudienceMEMBERS || *rules[1].Audience != portal.AppRouteRuleAudienceEXTERNALS || rules[2].Audience != nil {
		t.Fatalf("audiences: %+v", rules)
	}
	if _, err := parseRules([]string{"/x=sso@everyone"}); err == nil {
		t.Fatal("an unknown audience must be refused")
	}
}

func TestParseExpiry(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	for value, want := range map[string]time.Time{
		"30d":        now.Add(30 * 24 * time.Hour),
		"12h":        now.Add(12 * time.Hour),
		"2w":         now.Add(14 * 24 * time.Hour),
		"2026-12-31": time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC),
	} {
		got, set, err := parseExpiry(value, now)
		if err != nil || !set || !got.Equal(want) {
			t.Fatalf("%s: %v %v %v", value, got, set, err)
		}
	}
	if _, set, err := parseExpiry("never", now); err != nil || set {
		t.Fatal("never means no end")
	}
	for _, bad := range []string{"0d", "soon", "2026-12-01", "d"} {
		if _, _, err := parseExpiry(bad, now); err == nil {
			t.Fatalf("%q must be refused", bad)
		}
	}
}

func TestGuestCommands(t *testing.T) {
	p := &fakeGuestsPortal{}
	env := cmdtest.New(t, p, nil)
	route := "/" + fakeRouteID

	if err := env.Run(NewCmd, "guests", "list", "notebook", "--status", "active"); err != nil {
		t.Fatal(err)
	}
	if call, _ := p.last(); call != "GET "+route+"/guests?status=active" {
		t.Fatalf("list called %s", call)
	}
	if !strings.Contains(env.Out.String(), "ada@example.edu") {
		t.Fatalf("list output: %s", env.Out)
	}

	if err := env.Run(NewCmd, "guests", "add", "notebook", "bob@example.edu", "ada@example.edu", "--invite", "--expires", "30d"); err != nil {
		t.Fatal(err)
	}
	call, body := p.last()
	if call != "POST "+route+"/guests" || body["notify"] != true || body["expiresAt"] == nil || len(body["emails"].([]any)) != 2 {
		t.Fatalf("add sent %s %v", call, body)
	}

	if err := env.Run(NewCmd, "guests", "revoke", "notebook", "ADA@example.edu", "--yes"); err != nil {
		t.Fatal(err)
	}
	if call, _ := p.last(); call != "POST "+route+"/guests/"+guestID+"/revoke" {
		t.Fatalf("revoke called %s", call)
	}
	if err := env.Run(NewCmd, "guests", "sign-out", "notebook", guestID); err != nil {
		t.Fatal(err)
	}
	if call, _ := p.last(); call != "POST "+route+"/guests/"+guestID+"/sessions/revoke" {
		t.Fatalf("sign-out called %s", call)
	}
	if err := env.Run(NewCmd, "guests", "update", "notebook", "ada@example.edu", "--expires", "never"); err != nil {
		t.Fatal(err)
	}
	if call, body := p.last(); call != "PATCH "+route+"/guests/"+guestID || body["expiresAt"] != nil {
		t.Fatalf("update sent %s %v", call, body)
	}
	if err := env.Run(NewCmd, "guests", "remove", "notebook", "nobody@example.edu", "--yes"); err == nil {
		t.Fatal("an unknown guest must be not found")
	}
}

func TestRequestAndExternalsCommands(t *testing.T) {
	p := &fakeGuestsPortal{}
	env := cmdtest.New(t, p, nil)
	route := "/" + fakeRouteID

	if err := env.Run(NewCmd, "requests", "approve", "notebook", "cy@example.edu", "--expires", "2w"); err != nil {
		t.Fatal(err)
	}
	if call, body := p.last(); call != "POST "+route+"/access-requests/0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a0002/approve" || body["expiresAt"] == nil {
		t.Fatalf("approve sent %s %v", call, body)
	}
	if err := env.Run(NewCmd, "requests", "decline", "notebook", "cy@example.edu"); err != nil {
		t.Fatal(err)
	}
	if call, _ := p.last(); !strings.HasSuffix(call, "/decline") {
		t.Fatalf("decline called %s", call)
	}

	if err := env.Run(NewCmd, "externals", "allow", "notebook", "*@ncku.edu.tw"); err != nil {
		t.Fatal(err)
	}
	if call, body := p.last(); call != "POST "+route+"/externals/patterns" || body["effect"] != "ALLOW" || body["pattern"] != "*@ncku.edu.tw" {
		t.Fatalf("allow sent %s %v", call, body)
	}
	if err := env.Run(NewCmd, "externals", "remove", "notebook", "*@NCKU.edu.tw"); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, call := range p.calls {
		found = found || call == "POST "+route+"/externals/patterns/0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a0003/delete"
	}
	if !found {
		t.Fatalf("remove did not delete the rule: %v", p.calls)
	}
	if err := env.Run(NewCmd, "externals", "show", "notebook"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(env.Out.String(), `"pending": 1`) && !strings.Contains(env.Out.String(), `"pending":1`) {
		t.Fatalf("show output: %s", env.Out)
	}
}
