package route

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

func TestLabelFromSubdomain(t *testing.T) {
	defer i18n.Set(i18n.English)()
	cases := []struct {
		in, suffix, want, errPart string
	}{
		{in: "Notebook", suffix: "apps.hsulab.net", want: "notebook"},
		{in: "notebook.apps.hsulab.net", suffix: "apps.hsulab.net", want: "notebook"},
		{in: "notebook.apps.hsulab.net.", suffix: "apps.hsulab.net", want: "notebook"},
		{in: "NoteBook.Apps.HsuLab.net", suffix: "apps.hsulab.net", want: "notebook"},
		{in: "notebook.example.com", suffix: "apps.hsulab.net", errPart: "isn't under apps.hsulab.net"},
		{in: "a.b.apps.hsulab.net", suffix: "apps.hsulab.net", errPart: "more than one name"},
		{in: "https://notebook.apps.hsulab.net/", suffix: "apps.hsulab.net", errPart: "is a URL"},
		{in: "notebook.example.com", suffix: "", errPart: "one name"},
		{in: "bad_label", suffix: "apps.hsulab.net", want: "bad_label"}, // the Portal judges the label
	}
	for _, c := range cases {
		got, err := labelFromSubdomain(c.in, c.suffix)
		if c.errPart == "" {
			if err != nil || got != c.want {
				t.Errorf("%q: got %q, %v; want %q", c.in, got, err, c.want)
			}
			continue
		}
		e := clierr.AsError(err)
		if err == nil || !strings.Contains(e.Message, c.errPart) || e.Exit != clierr.ExitUsage || e.Hint == "" {
			t.Errorf("%q: got %q, %+v; want an error with %q and a hint", c.in, got, e, c.errPart)
		}
		if c.suffix != "" && !strings.Contains(e.Hint, "notebook."+c.suffix) {
			t.Errorf("%q: hint %q does not name the domain", c.in, e.Hint)
		}
	}
}

func TestRouteSuffixPerIngress(t *testing.T) {
	wan, internal := "apps.hsulab.net", "int.hsulab.net"
	o := &portal.AppRoutesOverview{Suffix: &wan, InternalSuffix: &internal}
	if got := routeSuffix(o, "WAN"); got != wan {
		t.Errorf("WAN: %q", got)
	}
	if got := routeSuffix(o, "INTERNAL"); got != internal {
		t.Errorf("INTERNAL: %q", got)
	}
	o.InternalSuffix = nil
	if got := routeSuffix(o, "INTERNAL"); got != wan {
		t.Errorf("INTERNAL without its own suffix: %q", got)
	}
}

func TestHostnameHints(t *testing.T) {
	defer i18n.Set(i18n.English)()
	for code, want := range map[string]string{"invalid_hostname": "<name>.apps.hsulab.net", "hostname_exists": "another --subdomain", "reserved_hostname": "another --subdomain"} {
		err := withHostnameHint(&clierr.Error{Code: code, Message: "x"}, "apps.hsulab.net")
		if e := clierr.AsError(err); !strings.Contains(e.Hint, want) {
			t.Errorf("%s: hint %q", code, e.Hint)
		}
	}
	plain := errors.New("network down")
	if err := withHostnameHint(plain, "x"); !errors.Is(err, plain) || err.Error() != plain.Error() {
		t.Error("other errors must pass through")
	}
}

// A hostname on another domain is refused before any route is created, and the hint names the
// domain this Portal uses.
func TestExposeRefusesAnotherDomainLocally(t *testing.T) {
	defer i18n.Set(i18n.English)()
	portal := &fakePortal{network: "10.1.2.0/24", probeOK: true, taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	err := env.Run(NewExposeCmd, "8080", "--host", "10.1.2.3", "--subdomain", "notebook.example.com", "--ingress", "internal", "--skip-probe")
	if err == nil || err.Code != "invalid_hostname" || err.Exit != clierr.ExitUsage {
		t.Fatalf("want a local invalid_hostname usage error, got %v", err)
	}
	if !strings.Contains(err.Message, "isn't under int.hsulab.net") || !strings.Contains(err.Hint, "notebook.int.hsulab.net") {
		t.Fatalf("message %q / hint %q", err.Message, err.Hint)
	}
	if _, creates, _, _ := portal.state(); creates != 0 {
		t.Fatalf("%d create requests sent", creates)
	}
}

func TestRouteParentFollowsTheZone(t *testing.T) {
	wan, internal, infra := "apps.hsulab.net", "int.hsulab.net", "infra.hsulab.net"
	o := &portal.AppRoutesOverview{Suffix: &wan, InternalSuffix: &internal, InfraSuffix: &infra, Namespace: "shixuan"}
	cases := []struct{ ingress, zone, namespace, want string }{
		{"WAN", "MEMBER", "", "shixuan.apps.hsulab.net"},
		{"INTERNAL", "MEMBER", "", "shixuan.int.hsulab.net"},
		{"WAN", "MEMBER", "henry", "henry.apps.hsulab.net"},
		{"WAN", "LAB", "", "apps.hsulab.net"},
		{"INTERNAL", "INFRA", "", "infra.hsulab.net"},
	}
	for _, c := range cases {
		if got := routeParent(o, c.ingress, c.zone, c.namespace); got != c.want {
			t.Errorf("routeParent(%s, %s, %q) = %q, want %q", c.ingress, c.zone, c.namespace, got, c.want)
		}
	}
	if label, err := labelFromSubdomain("kartsim.shixuan.apps.hsulab.net", routeParent(o, "WAN", "MEMBER", "")); err != nil || label != "kartsim" {
		t.Errorf("a pasted member host reads as its label: %q, %v", label, err)
	}
	if _, err := parseZone("galaxy"); err == nil {
		t.Error("an unknown --zone is refused")
	}
}

func TestListZones(t *testing.T) {
	defer i18n.Set(i18n.English)()
	p := newManageFake()
	member := strings.Replace(connectRoute, `"hostname":"gpu.apps.hsulab.net"`, `"hostname":"gpu.ada.apps.hsulab.net","zone":"MEMBER","namespace":"ada"`, 1)
	lab := strings.NewReplacer(connectRouteID, "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a1011",
		`"hostname":"gpu.apps.hsulab.net"`, `"hostname":"wiki.apps.hsulab.net","zone":"LAB","namespace":""`).Replace(connectRoute)
	p.answers["GET "+basePath] = `{"routes":[` + member + `,` + lab + `],"networks":[],"gateways":[],"suffix":"apps.hsulab.net","internalSuffix":"int.hsulab.net"}`
	env := cmdtest.New(t, p, nil)

	env.Factory.Output.Format = "table"
	if err := env.Run(NewCmd, "list"); err != nil {
		t.Fatal(err)
	}
	out := env.Out.String()
	if !strings.Contains(out, "ZONE") || !strings.Contains(out, "member (ada)") || !regexp.MustCompile(`wiki\.apps\.hsulab\.net +lab +`).MatchString(out) {
		t.Fatalf("zone column:\n%s", out)
	}

	env.Factory.Output.Format = "json"
	if err := env.Run(NewCmd, "list", "--zone", "LAB"); err != nil {
		t.Fatal(err)
	}
	var overview portal.AppRoutesOverview
	if err := json.Unmarshal(env.Out.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	if len(overview.Routes) != 1 || overview.Routes[0].Hostname != "wiki.apps.hsulab.net" {
		t.Fatalf("--zone lab: %+v", overview.Routes)
	}
	if err := env.Run(NewCmd, "list", "--zone", "infra"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(env.Out.String(), `"routes": []`) {
		t.Fatalf("--zone infra keeps an empty list: %s", env.Out.String())
	}
	for _, bad := range []string{"nope", "", " "} {
		if err := env.Run(NewCmd, "list", "--zone", bad); err == nil || err.Exit != clierr.ExitUsage {
			t.Fatalf("--zone %q: %v", bad, err)
		}
	}
}

func TestPickRoute(t *testing.T) {
	defer i18n.Set(i18n.English)()
	route := func(id, label, namespace, zone, app string) portal.AppRoute {
		var r portal.AppRoute
		host := label + ".apps.hsulab.net"
		if namespace != "" {
			host = label + "." + namespace + ".apps.hsulab.net"
		}
		raw := `{"id":"` + id + `","applicationId":"` + app + `","hostname":"` + host + `","hostnameLabel":"` + label + `","namespace":"` + namespace + `","zone":"` + zone + `"}`
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	const (
		labID   = "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a2001"
		aliceID = "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a2002"
		bobID   = "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a2003"
		wikiID  = "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a2004"
		appBob  = "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a2013"
	)
	routes := []portal.AppRoute{
		route(labID, "kartsim", "", "LAB", "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a2011"),
		route(aliceID, "kartsim", "alice", "MEMBER", "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a2012"),
		route(bobID, "kartsim", "bob", "MEMBER", appBob),
		route(wikiID, "wiki", "", "LAB", "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a2014"),
	}
	slugs := map[string]string{"bob-kart": appBob, "kartsim": appBob}
	appID := func(slug string) (string, bool) { id, ok := slugs[slug]; return id, ok }
	for ref, want := range map[string]string{
		"kartsim.apps.hsulab.net":      labID,   // full hostname
		"KartSim.Bob.Apps.HsuLab.net.": bobID,   // any case, trailing dot
		aliceID:                        aliceID, // ID
		"bob-kart":                     bobID,   // app slug
		"kartsim.alice":                aliceID, // <label>.<namespace>
		"wiki":                         wikiID,  // a label only one route has
	} {
		r, err := pickRoute(routes, ref, appID)
		if err != nil || r.Id.String() != want {
			t.Fatalf("%q: %v %v", ref, r, err)
		}
	}
	// An app slug beats a label: "kartsim" is the slug of Bob's app here.
	if r, err := pickRoute(routes, "kartsim", appID); err != nil || r.Id.String() != bobID {
		t.Fatalf("app slug before label: %v %v", r, err)
	}
	// Without that slug the label names three routes: refused, with every hostname.
	none := func(string) (string, bool) { return "", false }
	_, err := pickRoute(routes, "kartsim", none)
	var e *clierr.Error
	if !errors.As(err, &e) || e.Code != "ambiguous" || e.Exit != clierr.ExitUsage ||
		!strings.Contains(e.Hint, "kartsim.alice.apps.hsulab.net") || !strings.Contains(e.Hint, "kartsim.bob.apps.hsulab.net") || !strings.Contains(e.Hint, "kartsim.apps.hsulab.net") {
		t.Fatalf("ambiguous label: %+v", err)
	}
	if _, err := pickRoute(routes, "nope", none); !errors.As(err, &e) || e.Exit != clierr.ExitNotFound {
		t.Fatalf("unknown: %v", err)
	}

	// Commands go through it: delete by an ambiguous label sends nothing.
	p := newManageFake()
	p.answers["GET "+basePath] = `{"routes":[` + strings.Replace(connectRoute, `"hostname":"gpu.apps.hsulab.net"`, `"hostname":"gpu.apps.hsulab.net","namespace":"","zone":"LAB"`, 1) + `,` +
		strings.NewReplacer(connectRouteID, bobID, `"hostname":"gpu.apps.hsulab.net"`, `"hostname":"gpu.bob.apps.hsulab.net","namespace":"bob","zone":"MEMBER"`).Replace(connectRoute) +
		`],"networks":[],"gateways":[],"suffix":"apps.hsulab.net","internalSuffix":"int.hsulab.net"}`
	p.answers["GET /api/v1/admin/apps"] = `[]`
	env := cmdtest.New(t, p, nil)
	if err := env.Run(NewCmd, "delete", "gpu", "--yes"); err == nil || err.Code != "ambiguous" {
		t.Fatalf("delete by ambiguous label: %v", err)
	}
	for key := range p.calls {
		if !strings.HasPrefix(key, "GET ") {
			t.Fatalf("nothing may change on an ambiguous name: %s", key)
		}
	}
	if err := env.Run(NewCmd, "get", "gpu.bob"); err != nil || !strings.Contains(env.Out.String(), bobID) {
		t.Fatalf("label.namespace: %v", err)
	}
}

func TestZoneHints(t *testing.T) {
	defer i18n.Set(i18n.English)()
	for code, part := range map[string]string{
		"zone_needs_owner":    "owner set --person",
		"zone_unavailable":    "another --zone",
		"infra_needs_sign_in": "--access sso",
	} {
		err := withHostnameHint(&clierr.Error{Code: code, Exit: clierr.ExitInvalid}, "apps.hsulab.net")
		var e *clierr.Error
		if !errors.As(err, &e) || !strings.Contains(e.Hint, part) {
			t.Fatalf("%s: %+v", code, err)
		}
	}
}

func TestExposeStopAmbiguousName(t *testing.T) {
	defer i18n.Set(i18n.English)()
	_ = cmdtest.New(t, newManageFake(), nil) // a private config directory
	for id, host := range map[string]string{
		"0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a3001": "notebook.apps.hsulab.net",
		"0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a3002": "notebook.ada.apps.hsulab.net",
	} {
		if err := saveRecord(exposeRecord{RouteID: id, Hostname: host, Kind: kindService}); err != nil {
			t.Fatal(err)
		}
	}
	var e *clierr.Error
	if _, err := findRecord("notebook"); !errors.As(err, &e) || e.Code != "ambiguous" || !strings.Contains(e.Hint, "notebook.ada.apps.hsulab.net") {
		t.Fatalf("ambiguous: %v", err)
	}
	if r, err := findRecord("notebook.ada.apps.hsulab.net"); err != nil || r.RouteID != "0b4f7f1e-2a7e-4c55-9d43-4cfb9b0a3002" {
		t.Fatalf("by hostname: %v %v", r, err)
	}
}
