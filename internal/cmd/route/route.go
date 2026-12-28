package route

import (
	"context"
	"errors"
	"fmt"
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
		Long: `Manage app routes: hostnames under the lab's app suffix that the gateway forwards to a
self-hosted service, directly (an address) or through HsuLab Connect (a machine's service).
Members see and manage the routes they own; administrators see all. A route can be named by
its ID, hostname, the slug of the app it serves, <label>.<prefix> or its hostname label; a
label that several routes share (kartsim.apps, kartsim.ada.apps) is refused as ambiguous,
with their hostnames. ` + "`hsulab app route`" + ` is the same command. Create one with
` + "`hsulab app create --kind hosted`" + ` or ` + "`hsulab service`" + `; either is your own service
(zone member) unless an administrator chooses --zone lab or infra.

Internal routes (*.int.hsulab.net) work only on the lab network or VPN; WAN routes
(*.apps.hsulab.net) are public. Your own services live under your personal prefix
(<name>.<prefix>.apps.hsulab.net; the prefix is your username by default); administrators
also run lab apps (<name>.apps.hsulab.net, --zone lab) and infrastructure (<name>.infra.hsulab.net, --zone infra). Creating, changing and
deleting a route takes effect when it is saved.

To publish a service on this computer, ` + "`hsulab service`" + ` is quicker: it creates, checks and
publishes the route, and ` + "`hsulab service stop`" + ` removes it again.`,
		Example: `  hsulab route list
  hsulab route get notebook
  hsulab route update notebook --access roles --role member
  hsulab route update notebook --externals
  hsulab route guests add notebook ada@example.edu --invite
  hsulab route history notebook
  hsulab route delete notebook`,
	}
	cmd.AddCommand(newListCmd(f), newGetCmd(f), newUpdateCmd(f), newDeleteCmd(f), newPublishCmd(f),
		newProbeCmd(f), newNetworkCmd(f), newSSOCmd(f), newExternalsCmd(f), newGuestsCmd(f), newRequestsCmd(f),
		newHistoryCmd(f), newRevertCmd(f), newCheckCmd(f), newSignOutAllCmd(f), newTokensCmd(f))
	return cmd
}

func portalService(f *cmdutil.Factory) (service, error) {
	client, err := f.Portal()
	if err != nil {
		return service{}, err
	}
	return service{client: client}, nil
}

// find resolves a route by ID, hostname, app slug, <label>.<namespace> or hostname label.
func find(ctx context.Context, svc service, ref string) (*portal.AppRoute, error) {
	r, _, err := findWithOverview(ctx, svc, ref)
	return r, err
}

// ingressAfter is the ingress a route has once patch is applied.
func ingressAfter(r *portal.AppRoute, patch map[string]any) string {
	if v, ok := patch["ingress"]; ok {
		return fmt.Sprint(v)
	}
	return string(r.Ingress)
}

// findWithOverview is find that also returns the overview it searched (suffixes, roles).
func findWithOverview(ctx context.Context, svc service, ref string) (*portal.AppRoute, *portal.AppRoutesOverview, error) {
	overview, err := svc.overview(ctx)
	if err != nil {
		return nil, nil, err
	}
	r, err := pickRoute(overview.Routes, ref, func(slug string) (string, bool) { return svc.appIDBySlug(ctx, slug) })
	if err != nil {
		return nil, nil, err
	}
	return r, overview, nil
}

// pickRoute finds the route ref names, most exact first: its ID or full hostname; the slug of
// the app it serves; <label>.<namespace> (a member's own service); then a bare hostname label.
// Labels are unique only within a zone and namespace (kartsim.apps, kartsim.alice.apps,
// kartsim.bob.apps), so a label that names more than one route is refused, never guessed.
func pickRoute(routes []portal.AppRoute, ref string, appID func(slug string) (string, bool)) (*portal.AppRoute, error) {
	ref = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ref)), ".")
	for i := range routes {
		if routes[i].Id.String() == ref || strings.EqualFold(routes[i].Hostname, ref) {
			return &routes[i], nil
		}
	}
	// An app slug: a self-hosted service is the app its route serves.
	if id, ok := appID(ref); ok {
		for i := range routes {
			if routes[i].ApplicationId.String() == id {
				return &routes[i], nil
			}
		}
	}
	for i := range routes {
		if routes[i].Namespace != "" && strings.EqualFold(routes[i].HostnameLabel+"."+routes[i].Namespace, ref) {
			return &routes[i], nil
		}
	}
	var matches []*portal.AppRoute
	for i := range routes {
		if strings.EqualFold(routes[i].HostnameLabel, ref) {
			matches = append(matches, &routes[i])
		}
	}
	switch len(matches) {
	case 0:
		return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_route", ref), Hint: msg.T("hint_route_list")}
	case 1:
		return matches[0], nil
	}
	hosts := make([]string, len(matches))
	for i, r := range matches {
		hosts[i] = r.Hostname
	}
	return nil, &clierr.Error{
		Exit: clierr.ExitUsage, Code: "ambiguous", Message: msg.T("ambiguous_route", ref, len(matches)),
		Hint: msg.T("hint_ambiguous_route", strings.Join(hosts, ", ")), Details: map[string]any{"hostnames": hosts},
	}
}

func newListCmd(f *cmdutil.Factory) *cobra.Command {
	var zone string
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List routes and the publication state",
		Long: `List the routes you can see. ZONE (歸屬) is whose name space a route lives in: member
(someone's own service, with their personal prefix: <name>.<prefix>.apps.hsulab.net), lab
(<name>.apps.hsulab.net) or infra (<name>.infra.hsulab.net); --zone shows only one.`,
		Example: `  hsulab route list
  hsulab route list --zone lab
  hsulab route list --zone member -o json --jq '.routes[].hostname'`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var only portal.AppRouteZone
			if cmd.Flags().Changed("zone") {
				if strings.TrimSpace(zone) == "" {
					return clierr.UsageError("%s", msg.T("zone_invalid", zone))
				}
				z, err := parseZone(zone)
				if err != nil {
					return err
				}
				only = portal.AppRouteZone(z)
			}
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			overview, err := svc.overview(cmd.Context())
			if err != nil {
				return err
			}
			if only != "" {
				kept := []portal.AppRoute{}
				for _, r := range overview.Routes {
					if r.Zone == only {
						kept = append(kept, r)
					}
				}
				overview.Routes = kept
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(overview, func(t *output.Table) {
				t.Header(msg.T("col_hostname"), msg.T("col_zone"), msg.T("col_upstream"), msg.T("col_access"), msg.T("col_ingress"), msg.T("col_enabled"), "ID")
				for _, r := range overview.Routes {
					t.Row(orDash(r.Hostname), zoneText(r), UpstreamText(r),
						describeAccess(r), strings.ToLower(string(r.Ingress)), strconv.FormatBool(r.Enabled), r.Id.String())
				}
			})
		},
	}
	cmd.Flags().StringVar(&zone, "zone", "", "only routes in this zone (歸屬): member, lab or infra")
	_ = cmd.RegisterFlagCompletionFunc("zone", cobra.FixedCompletions([]string{"member", "lab", "infra"}, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

func newGetCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "get <id|hostname|app|label>",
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
				t.Field(msg.T("label_name"), r.Name)
				t.Field(msg.T("label_url"), orDash(routeURL(*r)))
				t.Field(msg.T("label_zone"), zoneText(*r))
				t.Field(msg.T("label_upstream"), UpstreamText(*r))
				t.Field(msg.T("label_access"), describeAccess(*r))
				t.Field(msg.T("label_ingress"), strings.ToLower(string(r.Ingress)))
				t.Field(msg.T("label_enabled"), strconv.FormatBool(r.Enabled))
				t.Field(msg.T("label_listed"), strconv.FormatBool(r.Listed))
				if len(r.SourceAllowlist) > 0 {
					t.Field(msg.T("label_allowed_sources"), strings.Join(r.SourceAllowlist, ", "))
				}
				for _, rule := range r.Rules {
					methods := msg.T("all_methods")
					if len(rule.Methods) > 0 {
						parts := make([]string, len(rule.Methods))
						for i, m := range rule.Methods {
							parts[i] = string(m)
						}
						methods = strings.Join(parts, ",")
					}
					t.Field(msg.T("label_rule"), fmt.Sprintf("%s (%s) → %s", rule.Prefix, methods, strings.ToLower(string(rule.Mode))))
				}
				t.Field(msg.T("label_revision"), strconv.Itoa(r.Revision))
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
	access   accessFlags
}

func newUpdateCmd(f *cmdutil.Factory) *cobra.Command {
	opts := &updateOptions{}
	cmd := &cobra.Command{
		Use:   "update <id|hostname|label>",
		Short: "Change a route; only the given flags are changed",
		Example: `  hsulab route update heron-0c41f7aa --access roles --role member
  hsulab route update notebook --upstream 10.70.20.15:8888
  hsulab route update notebook --disable`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			r, overview, err := findWithOverview(cmd.Context(), svc, args[0])
			if err != nil {
				return err
			}
			patch := map[string]any{"expectedRevision": r.Revision}
			flags := cmd.Flags()
			if flags.Changed("name") {
				patch["name"] = opts.name
			}
			if flags.Changed("subdomain") {
				label, err := labelFromSubdomain(opts.label, routeParent(overview, ingressAfter(r, patch), string(r.Zone), r.Namespace))
				if err != nil {
					return err
				}
				patch["hostnameLabel"] = label
			}
			if opts.enable && opts.disable {
				return clierr.UsageError("%s", msg.T("enable_disable"))
			}
			if opts.enable || opts.disable {
				patch["enabled"] = opts.enable
			}
			if flags.Changed("upstream") || flags.Changed("protocol") || flags.Changed("insecure") {
				if r.Upstream == nil {
					return clierr.UsageError("%s", msg.T("connect_route_upstream"))
				}
				upstream := *r.Upstream
				if flags.Changed("upstream") {
					host, port, err := parseUpstream(opts.upstream, "--upstream")
					if err != nil {
						return err
					}
					upstream.Host, upstream.Port = host, port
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
			if err := opts.access.patch(cmd, r.AccessPolicy, patch); err != nil {
				return err
			}
			if len(patch) == 1 {
				return clierr.UsageError("%s", msg.T("nothing_to_change"))
			}
			updated, err := svc.update(cmd.Context(), r.Id.String(), patch)
			if err != nil {
				if up, ok := patch["upstream"].(portal.AppRouteUpstream); ok {
					err = explainUpstreamError(err, up.Host)
				}
				return withHostnameHint(err, routeParent(overview, ingressAfter(r, patch), string(r.Zone), r.Namespace))
			}
			if updated.Upstream != nil && isServiceName(updated.Upstream.Host) {
				warnNotServed(cmd.Context(), f, svc, updated.Id.String(), updated.Upstream.Host)
			}
			return printChange(f, updated)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&opts.name, "name", "", "display name")
	flags.StringVar(&opts.label, "subdomain", "", "new hostname label")
	flags.StringVar(&opts.upstream, "upstream", "", "new upstream HOST:PORT: an IP address or an in-cluster Service <svc>.<ns>.svc")
	flags.StringVar(&opts.scheme, "protocol", "", "upstream protocol: http or https")
	flags.BoolVar(&opts.insecure, "insecure", false, "accept an invalid upstream TLS certificate")
	flags.BoolVar(&opts.enable, "enable", false, "enable the route")
	flags.BoolVar(&opts.disable, "disable", false, "disable the route")
	flags.Bool("publish", false, "no effect: route changes take effect when they are saved")
	_ = flags.MarkHidden("publish")
	opts.access.register(cmd, false)
	cmd.Flags().StringSliceVar(&opts.access.members, "member-id", nil, "require sign-in and replace the member list with these user UUIDs, including the owner (repeatable)")
	cmd.MarkFlagsMutuallyExclusive("access", "member-id")
	cmd.MarkFlagsMutuallyExclusive("role", "member-id")
	return cmd
}

func printChange(f *cmdutil.Factory, r *routeChanged) error {
	outcome := applied(r)
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(map[string]any{"route": r.AppRoute, "published": outcome}, func(t *output.Table) {
		t.Field(msg.T("label_updated"), r.Hostname)
		t.Field(msg.T("label_revision"), strconv.Itoa(r.Revision))
		printApplied(t, outcome)
	})
}

func newDeleteCmd(f *cmdutil.Factory) *cobra.Command {
	var yes, deleteSSO bool
	cmd := &cobra.Command{
		Use:   "delete <id|hostname|label>",
		Short: "Delete a route; the gateway stops serving it at once",
		Long: `Delete a route and its 應用目錄 entry. The removal takes effect immediately.

A linked single sign-on application is kept (as its own entry) unless --delete-sso is given.
For a route this computer exposes with ` + "`hsulab service`" + `, prefer ` + "`hsulab service stop`" + `, which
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
			question := msg.T("confirm_delete", r.Hostname, UpstreamText(*r))
			if deleteSSO {
				question = msg.T("confirm_delete_sso", r.Hostname, UpstreamText(*r))
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, question); err != nil {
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
				t.Field(msg.T("label_deleted"), r.Hostname)
				t.Field(msg.T("label_gateway"), gatewayRemoval(deleted))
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

// newPublishCmd is kept so existing scripts keep working: since Gateway v2 every route change takes effect
// when it is saved, and the Portal answers publish with the current configuration version.
func newPublishCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:    "publish",
		Short:  "No effect: route changes take effect when they are saved",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cmdutil.Status(f.IOStreams, "%s", msg.T("publish_noop"))
			return nil
		},
	}
	cmd.Flags().BoolP("yes", "y", false, "no effect")
	return cmd
}

func newProbeCmd(f *cmdutil.Factory) *cobra.Command {
	var scheme, path string
	var insecure, websocket bool
	cmd := &cobra.Command{
		Use:   "probe <host:port>",
		Short: "Ask the gateway whether it can reach an upstream",
		Example: `  hsulab route probe 10.70.20.15:8888
  hsulab route probe grafana.monitoring.svc:80 --path /login
  hsulab route probe 10.70.20.15:8443 --protocol https --insecure`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			host, port, err := parseUpstream(args[0], "the target")
			if err != nil {
				return err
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
				return explainUpstreamError(err, host)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			if err := printer.Print(probe, func(t *output.Table) {
				t.Header(msg.T("col_gateway"), "TCP", "HTTP", "TLS", "WEBSOCKET", msg.T("col_latency"))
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
				return &clierr.Error{Exit: clierr.ExitInvalid, Code: "gateway_cannot_reach", Message: msg.T("no_gateway_reached", args[0]), Hint: probeHint(probe)}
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
				t.Header("CIDR", msg.T("col_label"), msg.T("col_routes"), "ID")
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
			return printer.Print(network, func(t *output.Table) { t.Field(msg.T("label_approved"), network.Cidr+" ("+network.Label+")") })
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
					impact, err := svc.networkDeletion(cmd.Context(), n.Id.String())
					if err != nil {
						return err
					}
					for _, r := range impact.Unserved {
						cmdutil.Status(f.IOStreams, "%s", msg.T("network_unserved", r.Hostname))
					}
					for _, r := range impact.Relayed {
						cmdutil.Status(f.IOStreams, "%s", msg.T("network_relayed", r.Hostname))
					}
					if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_withdraw", n.Cidr, n.Label)); err != nil {
						return err
					}
					if err := svc.removeNetwork(cmd.Context(), n.Id.String()); err != nil {
						return err
					}
					printer, err := f.Printer()
					if err != nil {
						return err
					}
					return printer.Print(map[string]any{"removed": n.Id, "unserved": impact.Unserved, "relayed": impact.Relayed}, func(t *output.Table) { t.Field(msg.T("label_removed"), n.Cidr) })
				}
			}
			return &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_network", args[0]), Hint: msg.T("hint_network_list")}
		},
	}
	remove.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.AddCommand(remove)
	return cmd
}

func newSSOCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{Use: "sso", Short: "Link a route to the single sign-on application its service uses"}
	cmd.AddCommand(&cobra.Command{
		Use:     "link <route> <application-id>",
		Short:   "Link an existing OIDC or SAML application to the route",
		Example: "  hsulab route sso link notebook \"$(hsulab app get notebook-sso --jq .id)\"",
		Args:    cobra.ExactArgs(2),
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
				t.Field(msg.T("label_linked"), r.Hostname+" → "+args[1])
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
			return printer.Print(map[string]any{"route": r.Id, "linked": false}, func(t *output.Table) { t.Field(msg.T("label_unlinked"), r.Hostname) })
		},
	})
	return cmd
}
