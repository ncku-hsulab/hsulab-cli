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
	p.answers["GET "+basePath] = `{"routes":[` + member + `,` + lab + `],"networks":[],"gateways":[],"suffixes":{"WAN":"apps.hsulab.net"}}`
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
	if err := env.Run(NewCmd, "list", "--zone", "nope"); err == nil || err.Exit != clierr.ExitUsage {
		t.Fatalf("bad --zone: %v", err)
	}
}
