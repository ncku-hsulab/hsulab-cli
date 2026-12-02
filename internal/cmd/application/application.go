// Package application implements `hsulab app`: the Portal's application catalog and the
// single sign-on (OIDC/SAML) settings of each application.
package application

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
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

// find resolves an application by ID or slug.
func (s service) find(ctx context.Context, ref string) (*portal.AdminApplication, error) {
	apps, err := s.list(ctx, false)
	if err != nil {
		return nil, err
	}
	for i := range apps {
		if apps[i].Id.String() == ref || apps[i].Slug == ref {
			return &apps[i], nil
		}
	}
	return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_application", ref)}
}

// NewCmd returns `hsulab app`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "app",
		Aliases: []string{"apps"},
		Short:   "Manage Portal applications and their single sign-on settings",
		Long: `Manage the Portal's application catalog (應用目錄): bookmarks, OIDC and SAML applications
and forward-auth entries. Members manage applications they own; administrators manage all.

Apps created by ` + "`hsulab expose`" + ` or an app route belong to that route: change their address and
access with ` + "`hsulab route update`" + `, and remove them with ` + "`hsulab expose stop`" + ` (from the computer
that exposes them), ` + "`hsulab route delete`" + ` or ` + "`hsulab app delete`" + `.`,
		Example: `  hsulab app list --mine
  hsulab app get grafana
  hsulab app create --type oidc --slug grafana --name Grafana --category Monitoring \
    --url https://grafana.apps.hsulab.net --role member
  hsulab app delete grafana`,
	}
	cmd.AddCommand(newListCmd(f), newGetCmd(f), newCreateCmd(f), newUpdateCmd(f),
		newToggleCmd(f, "enable"), newToggleCmd(f, "disable"), newDeleteCmd(f), newSSOCmd(f))
	return cmd
}

func newListCmd(f *cmdutil.Factory) *cobra.Command {
	var mine bool
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List applications",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			apps, err := svc.list(cmd.Context(), mine)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(apps, func(t *output.Table) {
				t.Header(msg.T("col_slug"), msg.T("col_name"), msg.T("col_type"), msg.T("col_enabled"), msg.T("col_roles"), "ID")
				for _, a := range apps {
					t.Row(a.Slug, a.Name, string(a.Type), strconv.FormatBool(a.Enabled), strings.Join(a.Roles, ","), a.Id.String())
				}
			})
		},
	}
	cmd.Flags().BoolVar(&mine, "mine", false, "only applications you own")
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
			a, err := svc.find(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(a, func(t *output.Table) {
				t.Field(msg.T("label_name"), a.Name)
				t.Field(msg.T("label_slug"), a.Slug)
				t.Field(msg.T("label_type"), string(a.Type))
				t.Field(msg.T("label_url"), a.Url)
				t.Field(msg.T("label_enabled"), strconv.FormatBool(a.Enabled))
				t.Field(msg.T("label_access_roles"), strings.Join(a.Roles, ", "))
				t.Field(msg.T("label_directory_roles"), strings.Join(a.DirectoryRoles, ", "))
				t.Field(msg.T("label_category"), a.Category)
				if a.OidcClientId != nil {
					t.Field("OIDC client ID", *a.OidcClientId)
				}
				t.Field("ID", a.Id.String())
			})
		},
	}
}

type createOptions struct {
	slug, name, description, category, appType, url string
	roles, directoryRoles                           []string
}

func newCreateCmd(f *cmdutil.Factory) *cobra.Command {
	opts := &createOptions{}
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create an application",
		Long: `Create an application. For OIDC and SAML applications, configure the protocol afterwards
with ` + "`hsulab app sso set-oidc`" + ` or ` + "`set-saml`" + `.`,
		Example: `  hsulab app create --type oidc --slug grafana --name Grafana --url https://grafana.apps.hsulab.net --role member
  hsulab app create --type bookmark --slug wiki --name Wiki --url https://wiki.example.org --role member`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			appType := portal.CreateApplicationType(strings.ToUpper(strings.ReplaceAll(opts.appType, "-", "_")))
			switch appType {
			case portal.CreateApplicationTypeBOOKMARK, portal.CreateApplicationTypeOIDC, portal.CreateApplicationTypeSAML, portal.CreateApplicationTypeFORWARDAUTH:
			default:
				return clierr.UsageError("%s", msg.T("bad_type"))
			}
			input := portal.CreateApplication{
				Slug: opts.slug, Name: opts.name, Category: opts.category, Type: appType, Url: opts.url,
				Roles: make([]portal.CreateApplicationRoles, 0, len(opts.roles)),
			}
			if opts.description != "" {
				input.Description = &opts.description
			}
			for _, r := range opts.roles {
				input.Roles = append(input.Roles, portal.CreateApplicationRoles(r))
			}
			if cmd.Flags().Changed("directory-role") {
				roles := make([]portal.CreateApplicationDirectoryRoles, 0, len(opts.directoryRoles))
				for _, r := range opts.directoryRoles {
					roles = append(roles, portal.CreateApplicationDirectoryRoles(r))
				}
				input.DirectoryRoles = &roles
			}
			svc, err := newService(f)
			if err != nil {
				return err
			}
			created := &portal.Application{}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: appsPath, Body: input}, created); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(created, func(t *output.Table) {
				t.Field(msg.T("label_created"), created.Name+" ("+created.Slug+")")
				t.Field("ID", created.Id.String())
			})
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&opts.slug, "slug", "", "URL-safe identifier (required)")
	flags.StringVar(&opts.name, "name", "", "display name (required)")
	flags.StringVar(&opts.description, "description", "", "short description")
	flags.StringVar(&opts.category, "category", "", "directory category (required)")
	flags.StringVar(&opts.appType, "type", "", "bookmark, oidc, saml or forward-auth (required)")
	flags.StringVar(&opts.url, "url", "", "where the application lives (required)")
	flags.StringSliceVar(&opts.roles, "role", nil, "role allowed to sign in (repeatable)")
	flags.StringSliceVar(&opts.directoryRoles, "directory-role", nil, "role that sees it in the directory (repeatable; default: the access roles)")
	for _, name := range []string{"slug", "name", "category", "type", "url"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}

func newUpdateCmd(f *cmdutil.Factory) *cobra.Command {
	var name, description, category, url, owner, maintenance, alternative string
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
			if changed("owner") {
				if owner == "" || owner == "none" {
					patch["ownerId"] = nil
				} else {
					patch["ownerId"] = owner
				}
			}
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
	flags.StringVar(&category, "category", "", "directory category")
	flags.StringVar(&url, "url", "", "application URL")
	flags.StringSliceVar(&roles, "role", nil, "replace the access roles")
	flags.StringSliceVar(&directoryRoles, "directory-role", nil, "replace the directory roles")
	flags.BoolVar(&listed, "listed", false, "show in the directory")
	flags.IntVar(&sortOrder, "sort-order", 0, "directory sort order")
	flags.StringVar(&owner, "owner", "", "owner user ID, or none for administrators only (administrators)")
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
