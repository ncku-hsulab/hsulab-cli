package application

import (
	"context"
	"net/http"
	"strings"

	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/route"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// The kinds the Portal shows: 書籤, 單一登入應用 and 自架服務 (a route, reached directly or through
// HsuLab Connect), plus the NAS entry and forward-auth (前置驗證) entries.
const (
	kindBookmark = "bookmark"
	kindSSO      = "sso"
	kindHosted   = "hosted"
	kindNAS      = "nas"
	kindGateway  = "gateway"
)

var kinds = []string{kindBookmark, kindSSO, kindHosted, kindNAS, kindGateway}

// kindOf is the dashboard's rule (catalog/model.ts kindOf).
func kindOf(a portal.AdminApplication) string {
	if a.ManagedBy != nil {
		switch *a.ManagedBy {
		case portal.AdminApplicationManagedByNas:
			return kindNAS
		case portal.AdminApplicationManagedByAppRoute:
			return kindHosted
		}
	}
	switch a.Type {
	case portal.AdminApplicationTypeOIDC, portal.AdminApplicationTypeSAML:
		return kindSSO
	case portal.AdminApplicationTypeFORWARDAUTH:
		return kindGateway
	}
	return kindBookmark
}

// kindLabel is the kind as shown in tables: sso says its protocol, hosted how it is reached.
func kindLabel(a portal.AdminApplication, routes map[string]portal.AppRoute) string {
	kind := kindOf(a)
	switch kind {
	case kindSSO:
		return kind + "/" + strings.ToLower(string(a.Type))
	case kindHosted:
		if r, ok := routes[a.Id.String()]; ok {
			return kind + "/" + route.Via(r)
		}
	}
	return kind
}

// appView is an application with its kind, as `app list` and `app get` print it in JSON.
type appView struct {
	portal.AdminApplication
	Kind  string           `json:"kind"`
	Via   string           `json:"via,omitempty"`
	Route *portal.AppRoute `json:"route,omitempty"`
	// SignIn is a route app's linked single sign-on app, part of the same entry.
	SignIn *signInApp `json:"signIn,omitempty"`
}

// signInApp names a route's linked OIDC/SAML app.
type signInApp struct {
	ID      openapi_types.UUID `json:"id"`
	Slug    string             `json:"slug"`
	Kind    string             `json:"kind"`
	Enabled bool               `json:"enabled"`
}

// signInText is the linked sign-in app for tables: its slug, marked when it is disabled.
func signInText(s *signInApp) string {
	switch {
	case s == nil:
		return "-"
	case !s.Enabled:
		return msg.T("sign_in_disabled", s.Slug)
	}
	return s.Slug
}

// entries folds each route's linked sign-in app into the route's entry, as 我的應用 lists them:
// a record whose routeApplicationId names an app in the list is left out. Filter first: a
// sign-in app stays when its route's app was filtered away (app list --kind sso).
func entries(apps []portal.AdminApplication) []portal.AdminApplication {
	out := make([]portal.AdminApplication, 0, len(apps))
	for _, a := range apps {
		if byID(apps, a.RouteApplicationId) == nil {
			out = append(out, a)
		}
	}
	return out
}

// routesByApp maps application IDs to the routes that serve them; empty when none is needed or
// the caller cannot list routes.
func routesByApp(ctx context.Context, f *cmdutil.Factory, apps []portal.AdminApplication) map[string]portal.AppRoute {
	out := map[string]portal.AppRoute{}
	need := false
	for _, a := range apps {
		if kindOf(a) == kindHosted {
			need = true
			break
		}
	}
	if !need {
		return out
	}
	overview, err := route.Overview(ctx, f)
	if err != nil {
		return out
	}
	for _, r := range overview.Routes {
		out[r.ApplicationId.String()] = r
	}
	return out
}

func view(a portal.AdminApplication, routes map[string]portal.AppRoute, all []portal.AdminApplication) appView {
	v := appView{AdminApplication: a, Kind: kindOf(a)}
	if s := byID(all, a.SsoApplicationId); s != nil {
		v.SignIn = &signInApp{ID: s.Id, Slug: s.Slug, Kind: kindLabel(*s, nil), Enabled: s.Enabled}
	}
	if r, ok := routes[a.Id.String()]; ok {
		v.Via = route.Via(r)
		v.Route = &r
	}
	return v
}

func newListCmd(f *cmdutil.Factory) *cobra.Command {
	var mine, directory bool
	var kind string
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List applications you manage, or the ones in your directory (我的應用)",
		Long: `List the applications you can manage (members: the ones they own; administrators: all), with
their kind: bookmark (書籤), sso/oidc or sso/saml (單一登入應用), hosted/direct (自架服務 ·
直接連線) or hosted/connect (自架服務 · HsuLab Connect), nas and gateway (前置驗證).

A self-hosted service and the single sign-on app linked to its route are one entry with one
owner: SIGN-IN (登入) names the linked app, which commands also accept by its own slug.
--mine lists the entries you own, yourself or through a role you hold, as the Portal counts
them (administrators manage others without owning them).

--directory lists what you see in 我的應用 instead, with your favorites.`,
		Example: `  hsulab app list
  hsulab app list --kind hosted --mine
  hsulab app list --directory`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if kind != "" && !contains(kinds, kind) {
				return clierr.UsageError("%s", msg.T("bad_kind_filter"))
			}
			if directory {
				return listDirectory(cmd, f)
			}
			svc, err := newService(f)
			if err != nil {
				return err
			}
			apps, err := svc.list(cmd.Context(), mine)
			if err != nil {
				return err
			}
			routes := routesByApp(cmd.Context(), f, apps)
			kept := []portal.AdminApplication{}
			for _, a := range apps {
				if kind == "" || kindOf(a) == kind {
					kept = append(kept, a)
				}
			}
			views := []appView{}
			for _, a := range entries(kept) {
				views = append(views, view(a, routes, apps))
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(views, func(t *output.Table) {
				t.Header(msg.T("col_slug"), msg.T("col_name"), msg.T("col_kind"), msg.T("col_sign_in"), msg.T("col_category"), msg.T("col_enabled"), msg.T("col_owner"), "ID")
				for _, v := range views {
					t.Row(v.Slug, v.Name, kindLabel(v.AdminApplication, routes), signInText(v.SignIn), v.Category, yesNo(v.Enabled), ownerText(v.Owner), v.Id.String())
				}
			})
		},
	}
	cmd.Flags().BoolVar(&mine, "mine", false, "only the entries you own, yourself or through a role you hold")
	cmd.Flags().StringVar(&kind, "kind", "", "only this kind: bookmark, sso, hosted, nas or gateway")
	cmd.Flags().BoolVar(&directory, "directory", false, "list your directory (我的應用) instead, with favorites")
	_ = cmd.RegisterFlagCompletionFunc("kind", cobra.FixedCompletions(kinds, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

func listDirectory(cmd *cobra.Command, f *cmdutil.Factory) error {
	client, err := f.Portal()
	if err != nil {
		return err
	}
	var apps []portal.DirectoryApplication
	if err := client.Do(cmd.Context(), api.Request{Method: http.MethodGet, Path: "/api/v1/apps"}, &apps); err != nil {
		return err
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(apps, func(t *output.Table) {
		t.Header(msg.T("col_slug"), msg.T("col_name"), msg.T("col_category"), msg.T("col_favorite"), msg.T("col_url"))
		for _, a := range apps {
			fav := ""
			if a.Favorite {
				fav = "★"
			}
			t.Row(a.Slug, a.Name, a.Category, fav, orDash(a.Url))
		}
	})
}

// orDash is the table text for a value the Portal may leave empty.
func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func contains(values []string, v string) bool {
	for _, x := range values {
		if x == v {
			return true
		}
	}
	return false
}

func yesNo(b bool) string {
	if b {
		return msg.T("yes")
	}
	return msg.T("no")
}
