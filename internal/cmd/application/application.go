// Package application implements `hsulab app`: the Portal's application catalog and the
// single sign-on (OIDC/SAML) settings of each application.
package application

import (
	"context"
	"net/http"
	"strconv"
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

const appsPath = "/api/v1/admin/apps"

type service struct{ client *api.Client }

func newService(f *cmdutil.Factory) (service, error) {
	client, err := f.Portal()
	return service{client: client}, err
}

func (s service) list(ctx context.Context, mine bool) ([]portal.AdminApplication, error) {
	var apps []portal.AdminApplication
	req := api.Request{Method: http.MethodGet, Path: appsPath}
	if mine {
		req.Query = map[string][]string{"owner": {"me"}}
	}
	return apps, s.client.Do(ctx, req, &apps)
}

// find resolves an application by ID or slug. A route's sign-in app is found by its own slug
// too, although lists fold it into the route's entry.
func (s service) find(ctx context.Context, ref string) (*portal.AdminApplication, error) {
	a, _, err := s.findIn(ctx, ref)
	return a, err
}

// findIn is find that also returns every application it searched.
func (s service) findIn(ctx context.Context, ref string) (*portal.AdminApplication, []portal.AdminApplication, error) {
	apps, err := s.list(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	for i := range apps {
		if apps[i].Id.String() == ref || apps[i].Slug == ref {
			return &apps[i], apps, nil
		}
	}
	return nil, nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_application", ref), Hint: msg.T("hint_app_list")}
}

// byID finds an application in a list by ID.
func byID(apps []portal.AdminApplication, id *openapi_types.UUID) *portal.AdminApplication {
	if id == nil {
		return nil
	}
	for i := range apps {
		if apps[i].Id == *id {
			return &apps[i]
		}
	}
	return nil
}

// NewCmd returns `hsulab app`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "app",
		Aliases: []string{"apps"},
		Short:   "Manage Portal applications: bookmarks, single sign-on apps and self-hosted services",
		Long: `Manage the Portal's applications (應用). There are three kinds:

  bookmark   書籤: a link in the app directory, for anything with its own sign-in.
  sso        單一登入應用: a service that signs people in with HsuLab (OIDC or SAML).
  hosted     自架服務: 用 名稱.apps.hsulab.net 開放你架的服務 (open a service you run at
             name.apps.hsulab.net). Two connections:
               直接連線 (--via direct): the gateway connects to an address you give.
               HsuLab Connect (--via connect): a Connect machine's service, by path
                 自動 (auto, default), 直連 (direct) or 經中繼 (relay).
             存取保護 (--access): 免登入 (public), 單一登入 (sso, roles) or 外部人員 (external).

The app directory: 顯示在應用目錄 (--listed), 類別 (--category) and 位置 (--sort-order,
hsulab app order).

Members manage the applications they own; administrators manage all. A self-hosted service
is served by a route: change its address and who may open it with ` + "`hsulab route …`" + `
(` + "`hsulab app route …`" + ` is the same command), which also accepts the app's slug.`,
		Example: `  hsulab app list --mine
  hsulab app create --kind bookmark --slug wiki --name Wiki --url https://wiki.example.org --category 文件 --role member
  hsulab app create --kind sso --protocol oidc --slug grafana --name Grafana --category 監控 \
    --url https://grafana.apps.hsulab.net --role member --redirect-uri https://grafana.apps.hsulab.net/login/generic_oauth
  hsulab app create --kind hosted --via connect --slug lab-gpu --name "GPU Jupyter" --machine gpu-01 --service jupyter
  hsulab app owner set grafana --person ada
  hsulab app order grafana notebook wiki
  hsulab app delete grafana`,
	}
	alias := route.NewCmd(f)
	alias.Hidden = true
	alias.Aliases = nil
	cmd.AddCommand(newListCmd(f), newGetCmd(f), newCreateCmd(f), newUpdateCmd(f),
		newToggleCmd(f, "enable"), newToggleCmd(f, "disable"), newDeleteCmd(f), newSSOCmd(f),
		newFavoriteCmd(f), newCategoriesCmd(f), newOwnerCmd(f), newOrderCmd(f), newIconCmd(f),
		newLinksCmd(f), newTokenCmd(f), alias)
	return cmd
}

func newGetCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "get <id|slug>",
		Short: "Show one application",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			a, all, err := svc.findIn(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			routes := routesByApp(cmd.Context(), f, []portal.AdminApplication{*a})
			v := view(*a, routes, all)
			partOf := byID(all, a.RouteApplicationId)
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(v, func(t *output.Table) {
				t.Field(msg.T("label_name"), a.Name)
				t.Field(msg.T("label_slug"), a.Slug)
				t.Field(msg.T("label_kind"), kindLabel(*a, routes))
				t.Field(msg.T("label_url"), a.Url)
				t.Field(msg.T("label_enabled"), strconv.FormatBool(a.Enabled))
				t.Field(msg.T("label_owner"), ownerText(a.Owner))
				if v.SignIn != nil {
					t.Field(msg.T("label_sign_in_app"), signInText(v.SignIn))
				}
				if partOf != nil {
					t.Field(msg.T("label_part_of"), partOf.Slug)
				}
				t.Field(msg.T("label_access_roles"), strings.Join(a.Roles, ", "))
				t.Field(msg.T("label_listed"), strconv.FormatBool(a.Listed))
				t.Field(msg.T("label_directory_roles"), strings.Join(a.DirectoryRoles, ", "))
				t.Field(msg.T("label_category"), a.Category)
				t.Field(msg.T("label_sort_order"), strconv.Itoa(a.SortOrder))
				if a.OidcClientId != nil {
					t.Field("OIDC client ID", *a.OidcClientId)
				}
				if v.Route != nil {
					t.Field(msg.T("label_route"), v.Route.Hostname+" → "+route.UpstreamText(*v.Route))
				}
				for _, l := range a.Links {
					t.Field(msg.T("label_link"), l.Label+" "+l.Url)
				}
				if a.Maintenance != nil {
					t.Field(msg.T("label_maintenance"), a.Maintenance.Reason)
				}
				t.Field("ID", a.Id.String())
			})
		},
	}
}

func newUpdateCmd(f *cmdutil.Factory) *cobra.Command {
	var name, description, category, url, maintenance, alternative string
	var roles, directoryRoles []string
	var listed bool
	var sortOrder int
	cmd := &cobra.Command{
		Use:   "update <id|slug>",
		Short: "Change an application; only the given flags are changed",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			a, err := svc.find(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			changed := cmd.Flags().Changed
			patch := map[string]any{}
			set := func(flag, field string, value any) {
				if changed(flag) {
					patch[field] = value
				}
			}
			set("name", "name", name)
			set("description", "description", description)
			set("category", "category", category)
			set("url", "url", url)
			set("role", "roles", nonNil(roles))
			set("directory-role", "directoryRoles", nonNil(directoryRoles))
			set("listed", "listed", listed)
			set("sort-order", "sortOrder", sortOrder)
			if changed("maintenance") {
				if maintenance == "" {
					patch["maintenance"] = nil
				} else {
					m := map[string]any{"reason": maintenance, "alternativeUrl": nil}
					if alternative != "" {
						m["alternativeUrl"] = alternative
					}
					patch["maintenance"] = m
				}
			}
			if len(patch) == 0 {
				return clierr.UsageError("%s", msg.T("nothing_to_change"))
			}
			updated := &portal.AdminApplication{}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPatch, Path: appsPath + "/" + a.Id.String(), Body: patch}, updated); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(updated, func(t *output.Table) { t.Field(msg.T("label_updated"), updated.Name) })
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&name, "name", "", "display name")
	flags.StringVar(&description, "description", "", "short description")
	flags.StringVar(&category, "category", "", "類別: the app directory category")
	flags.StringVar(&url, "url", "", "application URL")
	flags.StringSliceVar(&roles, "role", nil, "replace who may use it (sso: who may sign in)")
	flags.StringSliceVar(&directoryRoles, "directory-role", nil, "replace the directory roles")
	flags.BoolVar(&listed, "listed", false, "顯示在應用目錄: show it in the app directory")
	flags.IntVar(&sortOrder, "sort-order", 0, "位置: position in the app directory, 0-9999 (several at once: hsulab app order)")
	flags.StringVar(&maintenance, "maintenance", "", "maintenance notice; empty clears it")
	flags.StringVar(&alternative, "alternative-url", "", "alternative URL shown during maintenance")
	return cmd
}

func newToggleCmd(f *cmdutil.Factory, action string) *cobra.Command {
	return &cobra.Command{
		Use:   action + " <id|slug>",
		Short: strings.ToUpper(action[:1]) + action[1:] + " an application",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			a, err := svc.find(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: appsPath + "/" + a.Id.String() + "/" + action}, nil); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"id": a.Id, "enabled": action == "enable"}, func(t *output.Table) {
				t.Field(msg.T("toggle_"+action), a.Name)
			})
		},
	}
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
