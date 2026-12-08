package route

import (
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// An INFRA route without a domain can come back with a null or empty host. The CLI must show a
// dash in tables and never print a bare "https://".
func TestRouteWithoutHostShowsDashNotBareScheme(t *testing.T) {
	defer i18n.Set(i18n.English)()
	if got := routeURL(portal.AppRoute{}); got != "" {
		t.Fatalf("routeURL without a host: %q", got)
	}
	if got := routeURL(portal.AppRoute{Hostname: "gpu.apps.hsulab.net"}); got != "https://gpu.apps.hsulab.net" {
		t.Fatalf("routeURL with a host: %q", got)
	}

	p := newManageFake()
	p.answers["GET "+basePath] = strings.Replace(p.answers["GET "+basePath], `"hostname":"gpu.apps.hsulab.net"`, `"hostname":null`, 1)
	env := cmdtest.New(t, p, nil)
	env.Factory.Output.Format = "table"

	if err := env.Run(NewCmd, "list"); err != nil {
		t.Fatal(err)
	}
	out := env.Out.String()
	if !strings.Contains(out, "—") || strings.Contains(out, "https://") {
		t.Fatalf("route list without a host:\n%s", out)
	}

	env.Out.Reset()
	if err := env.Run(NewCmd, "get", connectRouteID); err != nil {
		t.Fatal(err)
	}
	out = env.Out.String()
	if strings.Contains(out, "https://") || !strings.Contains(out, "—") {
		t.Fatalf("route get without a host:\n%s", out)
	}
}
