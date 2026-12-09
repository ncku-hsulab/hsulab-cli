package application

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

func newDeleteCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "delete <id|slug>",
		Short: "Delete an application, after showing what goes with it",
		Long: `Delete an application from the catalog. The Portal's impact preview is shown first: what is
deleted with it (its route, OIDC/SAML settings and credentials, extra links, role grants,
people's preferences) and what stays (a linked sign-in app, or a route that signed in with
it). Then it asks; --yes skips the question once you have reviewed the impact.

An app that belongs to an app route takes the route with it, and the gateway stops serving
it immediately. For a route this computer exposes, ` + "`hsulab service stop`" + ` also stops the
local process or agent; ` + "`hsulab route delete`" + ` deletes a route by its hostname.
First-party apps (NAS, the Portal's own entry, deployment-configured clients) can be deleted
too: the preview lists what else stops working, and you confirm by typing the slug (or pass
--yes after reviewing it). A deployment-configured app comes back on the next redeploy unless
it is also removed from the deployment settings.`,
		Example: `  hsulab app delete grafana            # shows the impact, then asks
  hsulab app delete grafana --yes      # after reviewing the impact`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			a, err := svc.find(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			path := appsPath + "/" + a.Id.String()
			impact := &portal.AppDeletion{}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodGet, Path: path + "/deletion"}, impact); err != nil {
				return err
			}
			removed, kept := describeDeletion(impact)
			cmdutil.Status(f.IOStreams, "%s", msg.T("deleting_removes", impact.App.Name, impact.App.Slug))
			for _, line := range removed {
				cmdutil.Status(f.IOStreams, "  - %s", line)
			}
			if len(kept) > 0 {
				cmdutil.Status(f.IOStreams, "%s", msg.T("kept"))
				for _, line := range kept {
					cmdutil.Status(f.IOStreams, "  - %s", line)
				}
			}
			if len(impact.Warnings) > 0 {
				cmdutil.Status(f.IOStreams, "%s", msg.T("first_party_warning"))
				for _, line := range impact.Warnings {
					cmdutil.Status(f.IOStreams, "  ! %s", line)
				}
			}
			// First-party apps take the stronger step: typing the slug instead of answering y.
			if len(impact.Warnings) > 0 && !yes {
				if err := confirmSlug(cmd.Context(), f, impact.App.Slug); err != nil {
					return err
				}
			} else if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_delete", impact.App.Slug)); err != nil {
				return err
			}
			deleted := &portal.AppDeleted{}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: path + "/delete", Body: map[string]any{}}, deleted); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			result := map[string]any{
				"deleted": impact.App.Id, "slug": impact.App.Slug, "impact": impact,
				"gatewayVersion": deleted.GatewayVersion, "removalPending": deleted.RemovalPending,
			}
			return printer.Print(result, func(t *output.Table) {
				t.Field(msg.T("label_deleted"), impact.App.Name+" ("+impact.App.Slug+")")
				if impact.Route != nil {
					switch {
					case deleted.RemovalPending:
						t.Field("Gateway", msg.T("gateway_removing", impact.Route.Hostname))
					case deleted.GatewayVersion != nil:
						t.Field("Gateway", msg.T("gateway_removed", impact.Route.Hostname, *deleted.GatewayVersion))
					default:
						t.Field("Gateway", msg.T("gateway_unpublished", impact.Route.Hostname))
					}
				}
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func confirmSlug(ctx context.Context, f *cmdutil.Factory, slug string) error {
	if !f.IOStreams.CanPrompt() {
		return clierr.UsageError("%s", msg.T("first_party_needs_yes"))
	}
	answer, err := cmdutil.Answer(ctx, f.IOStreams, func() {
		_, _ = fmt.Fprint(f.IOStreams.ErrOut, msg.T("type_to_confirm", slug))
	})
	if err != nil {
		return err
	}
	if strings.TrimSpace(answer) != slug {
		return clierr.ErrCanceled
	}
	return nil
}

// describeDeletion turns the Portal's impact preview into lines for people.
func describeDeletion(d *portal.AppDeletion) (removed, kept []string) {
	removed = append(removed, msg.T("del_entry", strings.ToLower(string(d.App.Type)), d.App.Name))
	if d.Route != nil {
		state := msg.T("del_never_published")
		if d.Route.Served {
			state = msg.T("del_stops_now")
		}
		removed = append(removed, msg.T("del_route", d.Route.Hostname, state))
	}
	if d.Sso != nil {
		removed = append(removed, msg.T("del_sso", string(d.Sso.Protocol)))
	}
	count := func(n int, one, many string) {
		if n == 1 {
			removed = append(removed, msg.T(one))
		} else if n > 1 {
			removed = append(removed, msg.T(many, n))
		}
	}
	count(d.Links, "del_link", "del_links")
	count(d.AccessRoles, "del_access_role", "del_access_roles")
	count(d.DirectoryRoles, "del_directory_role", "del_directory_roles")
	count(d.Preferences, "del_preference", "del_preferences")
	if d.Icon {
		removed = append(removed, msg.T("del_icon"))
	}
	if d.LinkedSignIn != nil {
		kept = append(kept, msg.T("kept_sign_in", d.LinkedSignIn.Name, d.LinkedSignIn.Slug))
	}
	if d.SignInFor != nil {
		kept = append(kept, msg.T("kept_route", d.SignInFor.Hostname))
	}
	return removed, kept
}
