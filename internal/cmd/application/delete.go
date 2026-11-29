package application

import (
	"bufio"
	"errors"
	"fmt"
	"io"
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
it immediately. For a route this computer exposes, ` + "`hsulab expose stop`" + ` also stops the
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
			cmdutil.Status(f.IOStreams, "Deleting %s (%s) removes:", impact.App.Name, impact.App.Slug)
			for _, line := range removed {
				cmdutil.Status(f.IOStreams, "  - %s", line)
			}
			if len(kept) > 0 {
				cmdutil.Status(f.IOStreams, "Kept:")
				for _, line := range kept {
					cmdutil.Status(f.IOStreams, "  - %s", line)
				}
			}
			if len(impact.Warnings) > 0 {
				cmdutil.Status(f.IOStreams, "Warning, this is a first-party app:")
				for _, line := range impact.Warnings {
					cmdutil.Status(f.IOStreams, "  ! %s", line)
				}
			}
			// First-party apps take the stronger step: typing the slug instead of answering y.
			if len(impact.Warnings) > 0 && !yes {
				if err := confirmSlug(f, impact.App.Slug); err != nil {
					return err
				}
			} else if err := cmdutil.Confirm(f.IOStreams, yes, fmt.Sprintf("Delete %s?", impact.App.Slug)); err != nil {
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
				t.Field("Deleted", impact.App.Name+" ("+impact.App.Slug+")")
				if impact.Route != nil {
					switch {
					case deleted.RemovalPending:
						t.Field("Gateway", impact.Route.Hostname+" is being removed (the Portal retries within 30 seconds)")
					case deleted.GatewayVersion != nil:
						t.Field("Gateway", fmt.Sprintf("已從閘道移除 — %s removed in configuration v%d", impact.Route.Hostname, *deleted.GatewayVersion))
					default:
						t.Field("Gateway", impact.Route.Hostname+" was never published")
					}
				}
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func confirmSlug(f *cmdutil.Factory, slug string) error {
	if !f.IOStreams.CanPrompt() {
		return clierr.UsageError("refusing to delete a first-party app without confirmation: review the warnings, then pass --yes")
	}
	_, _ = fmt.Fprintf(f.IOStreams.ErrOut, "Type %s to confirm: ", slug)
	answer, err := bufio.NewReader(f.IOStreams.In).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if strings.TrimSpace(answer) != slug {
		return clierr.ErrCanceled
	}
	return nil
}

// describeDeletion turns the Portal's impact preview into lines for people.
func describeDeletion(d *portal.AppDeletion) (removed, kept []string) {
	removed = append(removed, fmt.Sprintf("the %s entry %q", strings.ToLower(string(d.App.Type)), d.App.Name))
	if d.Route != nil {
		state := "never published"
		if d.Route.Served {
			state = "stops working immediately"
		}
		removed = append(removed, "its route "+d.Route.Hostname+" ("+state+")")
	}
	if d.Sso != nil {
		removed = append(removed, string(d.Sso.Protocol)+" settings and credentials: services can no longer sign people in with it")
	}
	count := func(n int, one, many string) {
		if n == 1 {
			removed = append(removed, "1 "+one)
		} else if n > 1 {
			removed = append(removed, fmt.Sprintf("%d %s", n, many))
		}
	}
	count(d.Links, "extra link", "extra links")
	count(d.AccessRoles, "access role grant", "access role grants")
	count(d.DirectoryRoles, "directory role", "directory roles")
	count(d.Preferences, "personal preference (pinned or hidden)", "personal preferences (pinned or hidden)")
	if d.Icon {
		removed = append(removed, "its icon")
	}
	if d.LinkedSignIn != nil {
		kept = append(kept, fmt.Sprintf("sign-in app %q (%s) becomes its own entry; settings and credentials unchanged", d.LinkedSignIn.Name, d.LinkedSignIn.Slug))
	}
	if d.SignInFor != nil {
		kept = append(kept, "route "+d.SignInFor.Hostname+" stays, without this sign-in app")
	}
	return removed, kept
}
