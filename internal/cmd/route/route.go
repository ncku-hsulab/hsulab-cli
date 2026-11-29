package route

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// NewCmd returns `hsulab route`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "route",
		Aliases: []string{"routes"},
		Short:   "Manage Portal app routes (gateway hostnames)",
		Long: `Manage app routes: hostnames under the lab's app suffix that the gateway forwards to an
upstream service. Members see and manage the routes they own; administrators see all.

Internal routes (*.int.hsulab.net) work only on the lab network or VPN; WAN routes
(*.apps.hsulab.net) are public. Creating and changing routes takes effect after
` + "`hsulab route publish`" + ` (or --publish); deleting takes effect immediately.

To publish a service on this computer, ` + "`hsulab expose`" + ` is quicker: it creates, checks and
publishes the route, and ` + "`hsulab expose stop`" + ` removes it again.`,
		Example: `  hsulab route list
  hsulab route get notebook
  hsulab route update notebook --access roles --role member --publish
  hsulab route delete notebook`,
	}
	cmd.AddCommand(newListCmd(f), newGetCmd(f), newUpdateCmd(f), newDeleteCmd(f), newPublishCmd(f),
		newProbeCmd(f), newNetworkCmd(f), newSSOCmd(f))
	return cmd
}

func portalService(f *cmdutil.Factory) (service, error) {
	client, err := f.Portal()
	if err != nil {
		return service{}, err
	}
	return service{client: client}, nil
}

// find resolves a route by ID, hostname or hostname label.
func find(ctx context.Context, svc service, ref string) (*portal.AppRoute, error) {
	overview, err := svc.overview(ctx)
	if err != nil {
		return nil, err
	}
	ref = strings.ToLower(ref)
	for i := range overview.Routes {
		r := &overview.Routes[i]
		if r.Id.String() == ref || r.Hostname == ref || r.HostnameLabel == ref {
			return r, nil
		}
	}
	return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: fmt.Sprintf("no route %q that you can manage", ref)}
}

func newListCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List routes and the publication state",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			overview, err := svc.overview(cmd.Context())
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(overview, func(t *output.Table) {
				t.Header("HOSTNAME", "UPSTREAM", "ACCESS", "INGRESS", "ENABLED", "ID")
				for _, r := range overview.Routes {
					t.Row(r.Hostname, fmt.Sprintf("%s://%s:%d", r.Upstream.Scheme, r.Upstream.Host, r.Upstream.Port),
						describeAccess(r), strings.ToLower(string(r.Ingress)), strconv.FormatBool(r.Enabled), r.Id.String())
				}
				if len(overview.Changes) > 0 {
					t.Row("", "", "", "", "", "")
					t.Row(fmt.Sprintf("%d unpublished change(s); run `hsulab route publish`", len(overview.Changes)), "", "", "", "", "")
				}
			})
		},
	}
}

func newGetCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "get <id|hostname|label>",
		Short: "Show one route",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			r, err := find(cmd.Context(), svc, args[0])
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(r, func(t *output.Table) {
				t.Field("Name", r.Name)
				t.Field("URL", routeURL(*r))
				t.Field("Upstream", fmt.Sprintf("%s://%s:%d", r.Upstream.Scheme, r.Upstream.Host, r.Upstream.Port))
				t.Field("Access", describeAccess(*r))
				t.Field("Ingress", strings.ToLower(string(r.Ingress)))
				t.Field("Enabled", strconv.FormatBool(r.Enabled))
				t.Field("Listed", strconv.FormatBool(r.Listed))
				if len(r.SourceAllowlist) > 0 {
					t.Field("Allowed sources", strings.Join(r.SourceAllowlist, ", "))
				}
				for _, rule := range r.Rules {
					methods := "all methods"
					if len(rule.Methods) > 0 {
						parts := make([]string, len(rule.Methods))
						for i, m := range rule.Methods {
							parts[i] = string(m)
						}
						methods = strings.Join(parts, ",")
					}
					t.Field("Rule", fmt.Sprintf("%s (%s) → %s", rule.Prefix, methods, strings.ToLower(string(rule.Mode))))
				}
				t.Field("Revision", strconv.Itoa(r.Revision))
				t.Field("ID", r.Id.String())
			})
		},
	}
}

type updateOptions struct {
	name     string
	label    string
	upstream string
	scheme   string
	insecure bool
	enable   bool
	disable  bool
	publish  bool
	access   accessFlags
}

func newUpdateCmd(f *cmdutil.Factory) *cobra.Command {
	opts := &updateOptions{}
	cmd := &cobra.Command{
		Use:   "update <id|hostname|label>",
		Short: "Change a route; only the given flags are changed",
		Example: `  hsulab route update heron-0c41f7aa --access roles --role member
  hsulab route update notebook --upstream 10.70.20.15:8888 --publish
  hsulab route update notebook --disable --publish`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			r, err := find(cmd.Context(), svc, args[0])
			if err != nil {
				return err
			}
			patch := map[string]any{"expectedRevision": r.Revision}
			flags := cmd.Flags()
			if flags.Changed("name") {
				patch["name"] = opts.name
			}
			if flags.Changed("subdomain") {
				patch["hostnameLabel"] = strings.ToLower(opts.label)
			}
			if opts.enable && opts.disable {
				return clierr.UsageError("--enable and --disable cannot be combined")
			}
			if opts.enable || opts.disable {
				patch["enabled"] = opts.enable
			}
			if flags.Changed("upstream") || flags.Changed("protocol") || flags.Changed("insecure") {
				upstream := r.Upstream
				if flags.Changed("upstream") {
					host, port, err := net.SplitHostPort(opts.upstream)
					if err != nil {
						return clierr.UsageError("--upstream must be IP:PORT")
					}
					upstream.Host = host
					if upstream.Port, err = strconv.Atoi(port); err != nil {
						return clierr.UsageError("--upstream port must be a number")
					}
				}
				if flags.Changed("protocol") {
					scheme, _, err := parseProtocol(opts.scheme)
					if err != nil {
						return err
					}
					upstream.Scheme = scheme
				}
				if flags.Changed("insecure") {
					upstream.Insecure = opts.insecure
				}
				patch["upstream"] = upstream
			}
			if err := opts.access.patch(cmd, patch); err != nil {
				return err
			}
			if len(patch) == 1 {
				return clierr.UsageError("nothing to change; pass at least one flag")
			}
			updated, err := svc.update(cmd.Context(), r.Id.String(), patch)
			if err != nil {
				return err
			}
			return printChange(f, cmd.Context(), svc, updated, opts.publish)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&opts.name, "name", "", "display name")
	flags.StringVar(&opts.label, "subdomain", "", "new hostname label")
	flags.StringVar(&opts.upstream, "upstream", "", "new upstream IP:PORT")
	flags.StringVar(&opts.scheme, "protocol", "", "upstream protocol: http or https")
	flags.BoolVar(&opts.insecure, "insecure", false, "accept an invalid upstream TLS certificate")
	flags.BoolVar(&opts.enable, "enable", false, "enable the route")
	flags.BoolVar(&opts.disable, "disable", false, "disable the route")
	flags.BoolVar(&opts.publish, "publish", false, "publish the gateway configuration afterwards")
	opts.access.register(cmd, false)
	return cmd
}

func printChange(f *cmdutil.Factory, ctx context.Context, svc service, r *portal.AppRoute, publish bool) error {
	result := map[string]any{"route": r}
	var outcome *publishOutcome
	if publish {
		outcome = publishAfterChange(ctx, svc)
		result["published"] = outcome
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(result, func(t *output.Table) {
		t.Field("Updated", r.Hostname)
		t.Field("Revision", strconv.Itoa(r.Revision))
		switch {
		case outcome == nil:
			t.Field("Published", "no — run `hsulab route publish`")
		case outcome.Done:
			t.Field("Published", fmt.Sprintf("gateway configuration v%d", outcome.Version))
		default:
			t.Field("Published", "no — "+outcome.Reason)
		}
	})
}

func newDeleteCmd(f *cmdutil.Factory) *cobra.Command {
	var yes, deleteSSO bool
	cmd := &cobra.Command{
		Use:   "delete <id|hostname|label>",
		Short: "Delete a route; the gateway stops serving it at once",
		Long: `Delete a route and its 應用目錄 entry. The removal takes effect immediately: the Portal
publishes only this removal to the gateway, without anyone's other pending changes.

A linked single sign-on application is kept (as its own entry) unless --delete-sso is given.
For a route this computer exposes with ` + "`hsulab expose`" + `, prefer ` + "`hsulab expose stop`" + `, which
also stops the local process or background agent.`,
		Example: `  hsulab route delete notebook
  hsulab route delete heron-0c41f7aa.apps.hsulab.net --yes
  hsulab route delete grafana --delete-sso`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			r, err := find(cmd.Context(), svc, args[0])
			if err != nil {
				return err
			}
			impact := fmt.Sprintf("Delete route %s (→ %s:%d)", r.Hostname, r.Upstream.Host, r.Upstream.Port)
			if deleteSSO {
				impact += " and its linked single sign-on application"
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, impact+"?"); err != nil {
				return err
			}
			deleted, err := svc.removeRoute(cmd.Context(), r.Id.String(), deleteSSO)
			if err != nil {
				return err
			}
			result := map[string]any{
				"deleted": r.Id, "hostname": r.Hostname,
				"gatewayVersion": deleted.GatewayVersion, "removalPending": deleted.RemovalPending,
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(result, func(t *output.Table) {
				t.Field("Deleted", r.Hostname)
				t.Field("Gateway", gatewayRemoval(deleted))
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.Flags().BoolVar(&deleteSSO, "delete-sso", false, "also delete the linked single sign-on application")
	// Kept so existing scripts keep working: deletions are published by the Portal now.
	cmd.Flags().Bool("publish", false, "no effect: deletions take effect immediately")
	_ = cmd.Flags().MarkHidden("publish")
	return cmd
}

func newPublishCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "publish",
		Short: "Publish pending route changes to the gateway",
		Long: `Publish every pending route change as a new signed gateway configuration. Members can
publish only when all pending changes are their own.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			overview, err := svc.overview(cmd.Context())
			if err != nil {
				return err
			}
			if len(overview.Changes) == 0 && !overview.UpstreamPolicyChanged {
				printer, err := f.Printer()
				if err != nil {
					return err
				}
				return printer.Print(map[string]any{"published": false, "reason": "no pending changes"}, func(t *output.Table) {
					t.Field("Published", "nothing to publish")
				})
			}
			summary := make([]string, 0, len(overview.Changes))
			for _, c := range overview.Changes {
				summary = append(summary, fmt.Sprintf("  %s %s", strings.ToLower(string(c.Kind)), c.Hostname))
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, "Publish these changes?\n"+strings.Join(summary, "\n")+"\n"); err != nil {
				return err
			}
			var expected *int
			if overview.Published != nil {
				expected = &overview.Published.Version
			}
			published, err := svc.publish(cmd.Context(), expected)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(published, func(t *output.Table) {
				t.Field("Published", fmt.Sprintf("gateway configuration v%d (%d routes)", published.Version, published.Routes))
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func newProbeCmd(f *cmdutil.Factory) *cobra.Command {
	var scheme, path string
	var insecure, websocket bool
	cmd := &cobra.Command{
		Use:   "probe <ip:port>",
		Short: "Ask the gateway whether it can reach an upstream",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			host, portText, err := net.SplitHostPort(args[0])
			if err != nil {
				return clierr.UsageError("target must be IP:PORT")
			}
			port, err := strconv.Atoi(portText)
			if err != nil {
				return clierr.UsageError("port must be a number")
			}
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			probe, err := svc.probe(cmd.Context(), portal.GatewayProbeInput{Host: host, Port: port, Scheme: portal.GatewayProbeInputScheme(scheme), Insecure: &insecure, Path: &path, Websocket: &websocket}, 10*time.Second)
			if errors.Is(err, errProbeUnsupported) {
				return &clierr.Error{Exit: clierr.ExitError, Code: "probe_unsupported", Message: err.Error()}
			}
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			if err := printer.Print(probe, func(t *output.Table) {
				t.Header("GATEWAY", "TCP", "HTTP", "TLS", "WEBSOCKET", "LATENCY")
				for _, r := range probe.Results {
					httpStatus, tls, ws, latency := "-", "-", "-", "-"
					if r.Http != nil {
						httpStatus = strconv.Itoa(r.Http.Status)
					}
					if r.Tls != nil {
						tls = string(*r.Tls)
					}
					if r.Websocket != nil {
						ws = string(*r.Websocket)
					}
					if r.LatencyMs != nil {
						latency = fmt.Sprintf("%dms", *r.LatencyMs)
					}
					t.Row(r.GatewayName, string(r.Tcp), httpStatus, tls, ws, latency)
				}
			}); err != nil {
				return err
			}
			if !reachable(probe, websocket) {
				return &clierr.Error{Exit: clierr.ExitInvalid, Code: "gateway_cannot_reach", Message: "no gateway could reach " + args[0]}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&scheme, "protocol", "http", "http or https")
	cmd.Flags().StringVar(&path, "path", "/", "path to request")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "accept an invalid TLS certificate")
	cmd.Flags().BoolVar(&websocket, "websocket", false, "also test a WebSocket upgrade")
	return cmd
}

func newNetworkCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "network",
		Short: "List or manage networks approved for upstreams (adding and removing: administrators)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List approved upstream networks",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			overview, err := svc.overview(cmd.Context())
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"networks": overview.Networks, "allowAnyUpstream": overview.AllowAnyUpstream}, func(t *output.Table) {
				t.Header("CIDR", "LABEL", "ROUTES", "ID")
				for _, n := range overview.Networks {
					t.Row(n.Cidr, n.Label, strconv.Itoa(n.Routes), n.Id.String())
				}
			})
		},
	}, &cobra.Command{
		Use:   "add <cidr> <label>",
		Short: "Approve a network for upstreams",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			network, err := svc.addNetwork(cmd.Context(), args[0], args[1])
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(network, func(t *output.Table) { t.Field("Approved", network.Cidr+" ("+network.Label+")") })
		},
	})
	var yes bool
	remove := &cobra.Command{
		Use:   "remove <id|cidr>",
		Short: "Withdraw approval for a network",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			overview, err := svc.overview(cmd.Context())
			if err != nil {
				return err
			}
			for _, n := range overview.Networks {
				if n.Id.String() == args[0] || n.Cidr == args[0] {
					if err := cmdutil.Confirm(f.IOStreams, yes, fmt.Sprintf("Withdraw approval for %s (%s)?", n.Cidr, n.Label)); err != nil {
						return err
					}
					if err := svc.removeNetwork(cmd.Context(), n.Id.String()); err != nil {
						return err
					}
					printer, err := f.Printer()
					if err != nil {
						return err
					}
					return printer.Print(map[string]any{"removed": n.Id}, func(t *output.Table) { t.Field("Removed", n.Cidr) })
				}
			}
			return &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: "no approved network " + args[0]}
		},
	}
	remove.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.AddCommand(remove)
	return cmd
}

func newSSOCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{Use: "sso", Short: "Link a route to the single sign-on application its service uses"}
	cmd.AddCommand(&cobra.Command{
		Use:   "link <route> <application-id>",
		Short: "Link an existing OIDC or SAML application to the route",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			r, err := find(cmd.Context(), svc, args[0])
			if err != nil {
				return err
			}
			if err := svc.linkSSO(cmd.Context(), r.Id.String(), args[1]); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"route": r.Id, "applicationId": args[1], "linked": true}, func(t *output.Table) {
				t.Field("Linked", r.Hostname+" → "+args[1])
			})
		},
	}, &cobra.Command{
		Use:   "unlink <route>",
		Short: "Unlink the route's single sign-on application (the application is kept)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			r, err := find(cmd.Context(), svc, args[0])
			if err != nil {
				return err
			}
			if err := svc.unlinkSSO(cmd.Context(), r.Id.String()); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"route": r.Id, "linked": false}, func(t *output.Table) { t.Field("Unlinked", r.Hostname) })
		},
	})
	return cmd
}
