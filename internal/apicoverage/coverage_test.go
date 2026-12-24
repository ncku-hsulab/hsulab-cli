//go:build connect2

// The mapped commands are those of the released build.

package apicoverage

import (
	"os"
	"testing"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/app"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/root"
)

type api struct {
	name       string
	spec       string
	covered    map[string][]string
	exceptions []Exception
}

var apis = []api{
	{"website", "../api/site/openapi.json", Site, SiteExceptions},
	{"portal", "../api/portal/openapi.json", Portal, PortalExceptions},
}

// Every operation in the vendored contracts has a command or a reasoned exception, and every
// entry still matches an operation.
func TestEveryOperationIsCoveredOrExcepted(t *testing.T) {
	for _, a := range apis {
		t.Run(a.name, func(t *testing.T) {
			data, err := os.ReadFile(a.spec)
			if err != nil {
				t.Fatal(err)
			}
			ops, err := Operations(data)
			if err != nil {
				t.Fatal(err)
			}
			if len(ops) == 0 {
				t.Fatalf("%s: no operations", a.spec)
			}
			used := map[string]bool{}
			for _, op := range SortedKeys(ops) {
				_, mapped := a.covered[op]
				var excepted []string
				for _, e := range a.exceptions {
					if e.Matches(op) {
						excepted = append(excepted, e.Pattern)
						used[e.Pattern] = true
					}
				}
				switch {
				case mapped && len(excepted) > 0:
					t.Errorf("%s is mapped to a command and also excepted by %q", op, excepted)
				case !mapped && len(excepted) == 0:
					t.Errorf("%s has no CLI command: add it to apicoverage.%s or, with a reason, to its exceptions", op, mapName(a.name))
				}
			}
			for _, op := range SortedKeys(a.covered) {
				if _, ok := ops[op]; !ok {
					t.Errorf("stale: %s is mapped but not in %s", op, a.spec)
				}
				if len(a.covered[op]) == 0 {
					t.Errorf("%s is mapped to no command", op)
				}
			}
			for _, e := range a.exceptions {
				if e.Reason == "" {
					t.Errorf("exception %q has no reason", e.Pattern)
				}
				if !used[e.Pattern] {
					t.Errorf("stale: exception %q matches no operation in %s", e.Pattern, a.spec)
				}
			}
		})
	}
}

// Mapped commands exist in the real command tree; the generic `hsulab api` never counts.
func TestMappedCommandsExist(t *testing.T) {
	paths := map[string]bool{}
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		paths[c.CommandPath()] = true
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root.New(app.NewFactory()))
	for cmd := range Commands() {
		if cmd == "hsulab api" {
			t.Errorf("hsulab api is generic and does not cover operations")
		}
		if !paths[cmd] {
			t.Errorf("mapped command %q is not in the command tree", cmd)
		}
	}
}

func TestExceptionMatches(t *testing.T) {
	cases := []struct {
		pattern, op string
		want        bool
	}{
		{"* /api/v1/me/mfa*", "POST /api/v1/me/mfa/totp/setup", true},
		{"* /api/v1/me/mfa*", "GET /api/v1/me/mfa", true},
		{"* /api/v1/me/passkeys/*", "GET /api/v1/me/passkeys", false},
		{"GET /api/v1/x", "POST /api/v1/x", false},
		{"GET /api/v1/x", "GET /api/v1/x", true},
		{"GET /api/v1/x", "GET /api/v1/x/y", false},
	}
	for _, c := range cases {
		if got := (Exception{Pattern: c.pattern}).Matches(c.op); got != c.want {
			t.Errorf("%q matches %q = %v, want %v", c.pattern, c.op, got, c.want)
		}
	}
}

func mapName(api string) string {
	if api == "website" {
		return "Site"
	}
	return "Portal"
}
