package route

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
	"github.com/ncku-hsulab/hsulab-cli/internal/netcheck"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

type exposeOptions struct {
	port      int
	protocol  string
	subdomain string
	host      string
	name      string
	path      string
	insecure  bool
	noPublish bool
	skipProbe bool
	disabled  bool
	service   bool
	test      bool
	// ingressSet is true when --ingress was given (the default may fall back, a choice may not).
	ingressSet bool
	access     accessFlags
}

// NewExposeCmd returns `hsulab expose`.
func NewExposeCmd(f *cmdutil.Factory) *cobra.Command {
	opts := &exposeOptions{}
	cmd := &cobra.Command{
		Use:   "expose <port>",
		Short: "Publish a service on this computer through the lab gateway",
		Long: `Give a service running on this computer an HTTPS address through the lab gateway.

  hsulab expose 8080             temporary: until Ctrl-C (like a tunnel)
  hsulab expose 8080 --service   permanent: a background agent keeps it
  hsulab expose --test           try it with a built-in "who am I" page
  hsulab expose list             what this computer exposes
  hsulab expose stop <name>      delete one (and stop its agent)

Temporary (default). The command stays in the foreground, prints the URL and reports when
the service comes up or stops answering; if nothing listens yet it waits instead of failing.
Ctrl-C deletes the route. If the computer sleeps or the process dies, the Portal deletes the
route about two minutes after the last heartbeat. If someone deletes the route on the web,
the command says so and exits with status 7; it never creates the route again.

Permanent (--service). The route stays, and a background agent for your user (launchd on
macOS, a systemd user unit on Linux, a Task Scheduler task on Windows; no administrator
rights) reports "last seen" to the Portal. The route survives the computer being off; the
agent removes itself when the route is deleted on the web. Stop it with ` + "`hsulab expose stop`" + `.

Where the URL works (--ingress):
  wan (default)       https://<name>.apps.hsulab.net, on the public internet
  internal            https://<name>.int.hsulab.net, only on the lab network or VPN
(When the Portal has no public entrypoint, the default falls back to internal and says so.)

Who may open it (--access):
  sso (default)       anyone signed in to HsuLab
  roles --role X      only people with role X (repeat --role for more)
  public              anyone, without signing in

The name (--subdomain) defaults to a generated "<word>-<8 hex>" label such as heron-0c41f7aa.

Before creating anything, the CLI picks this computer's address inside a network the Portal
approved for upstreams, checks that the port accepts connections on that address (a service
bound only to 127.0.0.1 cannot be reached: bind it to 0.0.0.0), and asks the gateway to
connect. WebSocket upgrades are proxied; --protocol ws also checks the upgrade handshake.

--test starts a small web server on a free port and exposes it temporarily. Its page shows
who the gateway says you are, the identity headers your service would receive, and whether
the signed X-HsuLab-Identity header verifies; /api/whoami returns the same as JSON.`,
		Example: `  # Jupyter on port 8888, until Ctrl-C, for anyone signed in to HsuLab
  hsulab expose 8888

  # The same, but only reachable on the lab network or VPN
  hsulab expose 8888 --ingress internal

  # A fixed name, only for lab members, kept running in the background
  hsulab expose 3000 --subdomain notebook --access roles --role member --service

  # See what your service would receive from the gateway
  hsulab expose --test

  # HTTPS upstream with a self-signed certificate
  hsulab expose 8443 --protocol https --insecure

  hsulab expose list
  hsulab expose stop notebook`,
		Args: func(_ *cobra.Command, args []string) error {
			switch {
			case opts.test && len(args) > 0:
				return clierr.UsageError("%s", msg.T("test_no_port"))
			case opts.test:
				return nil
			case len(args) == 0:
				return exposeUsage()
			case len(args) > 1:
				return clierr.UsageError("%s", msg.T("one_port", len(args)))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.ingressSet = cmd.Flags().Changed("ingress")
			if !opts.test {
				port, err := strconv.Atoi(args[0])
				if err != nil || port < 1 || port > 65535 {
					return &clierr.Error{
						Exit: clierr.ExitUsage, Code: "usage",
						Message: msg.T("not_a_port", args[0]),
						Hint:    msg.T("hint_subcommands"),
					}
				}
				opts.port = port
			}
			return runExpose(cmd.Context(), f, opts)
		},
	}
	cmd.AddCommand(newExposeListCmd(f), newExposeStopCmd(f), newExposeAgentCmd(f))
	flags := cmd.Flags()
	flags.StringVar(&opts.protocol, "protocol", "http", "upstream protocol: http, https, ws or wss (ws/wss also verify WebSocket upgrades)")
	flags.StringVar(&opts.subdomain, "subdomain", "", "name in the URL, e.g. notebook → notebook.apps.hsulab.net (default: generated, e.g. heron-0c41f7aa)")
	flags.StringVar(&opts.host, "host", "", "upstream IP address (default: this machine's address in an approved network)")
	flags.StringVar(&opts.name, "name", "", "display name (default: the hostname label)")
	flags.StringVar(&opts.path, "probe-path", "/", "path requested when probing the service")
	flags.BoolVar(&opts.insecure, "insecure", false, "accept an invalid TLS certificate from an https upstream")
	flags.BoolVar(&opts.noPublish, "no-publish", false, "save the route without publishing the gateway configuration")
	flags.BoolVar(&opts.skipProbe, "skip-probe", false, "skip the local and gateway reachability checks")
	flags.BoolVar(&opts.disabled, "disabled", false, "create the route disabled")
	flags.BoolVar(&opts.service, "service", false, "permanent: keep the route and run a background agent on this computer instead of staying in the foreground")
	flags.BoolVar(&opts.test, "test", false, "expose a built-in \"who am I\" test page (no port needed; temporary)")
	opts.access.register(cmd, true)
	_ = cmd.RegisterFlagCompletionFunc("protocol", cobra.FixedCompletions([]string{"http", "https", "ws", "wss"}, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

// exposeResult is the machine-readable outcome.
type exposeResult struct {
	Route     portal.AppRoute       `json:"route"`
	URL       string                `json:"url"`
	Lease     string                `json:"lease"`
	Published *publishOutcome       `json:"published"`
	Checks    *reachability         `json:"checks,omitempty"`
	Network   *netcheck.Candidate   `json:"network,omitempty"`
	Gateway   []portal.GatewayAgent `json:"gateways,omitempty"`
	Agent     *agentUnit            `json:"agent,omitempty"`
}

type publishOutcome struct {
	Done    bool   `json:"done"`
	Version int    `json:"version,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

type reachability struct {
	LocalListening bool                 `json:"localListening"`
	LoopbackOnly   bool                 `json:"loopbackOnly,omitempty"`
	GatewayProbe   *portal.GatewayProbe `json:"gatewayProbe,omitempty"`
	ProbeSkipped   string               `json:"probeSkipped,omitempty"`
}

func runExpose(ctx context.Context, f *cmdutil.Factory, opts *exposeOptions) error {
	if opts.test {
		switch {
		case opts.service:
			return clierr.UsageError("%s", msg.T("test_with_service"))
		case opts.host != "":
			return clierr.UsageError("%s", msg.T("test_with_host"))
		case opts.protocol != "http":
			return clierr.UsageError("%s", msg.T("test_with_protocol"))
		}
	}
	scheme, websocket, err := parseProtocol(opts.protocol)
	if err != nil {
		return err
	}
	client, err := f.Portal()
	if err != nil {
		return err
	}
	svc := service{client: client}
	overview, err := svc.overview(ctx)
	if err != nil {
		return err
	}
	if !overview.Configured {
		return &clierr.Error{Exit: clierr.ExitError, Code: "gateway_not_configured", Message: msg.T("no_gateway")}
	}
	input := portal.AppRouteInput{Enabled: !opts.disabled}
	if err := opts.access.apply(&input); err != nil {
		return err
	}
	if *input.Ingress == portal.AppRouteInputIngressWAN && !overview.WanConfigured && !opts.ingressSet {
		internal := portal.AppRouteInputIngressINTERNAL
		input.Ingress = &internal
		cmdutil.Status(f.IOStreams, "%s", msg.T("note_no_wan"))
	}
	if *input.Ingress == portal.AppRouteInputIngressWAN && !overview.WanConfigured {
		return &clierr.Error{
			Exit: clierr.ExitInvalid, Code: "wan_ingress_not_configured",
			Message: msg.T("wan_not_enabled"), Hint: msg.T("hint_wan_not_enabled"),
		}
	}

	suffix := routeSuffix(overview, string(*input.Ingress))
	if opts.subdomain != "" {
		if opts.subdomain, err = labelFromSubdomain(opts.subdomain, suffix); err != nil {
			return err
		}
	}

	candidate, err := chooseUpstream(overview, opts.host)
	if err != nil {
		return err
	}
	var test *testServer
	if opts.test {
		if test, err = startTestServer(f, candidate.Address); err != nil {
			return err
		}
		defer test.close()
		opts.port = test.port
		if opts.name == "" {
			opts.name = "hsulab expose --test"
		}
	}
	checks := &reachability{}
	if !opts.skipProbe {
		if err := checkReachable(ctx, f, svc, candidate, opts, scheme, websocket, checks); err != nil {
			return err
		}
	} else {
		checks.ProbeSkipped = "--skip-probe"
	}

	// A service host is prepared before the route exists, so an unsupported platform fails early.
	var host *agentHost
	if opts.service {
		if host, err = currentAgentHost(); err != nil {
			return err
		}
	}
	lease := portal.Temporary
	if opts.service {
		lease = portal.Service
	}
	device := deviceName()
	input.Lease, input.LeaseDevice = &lease, &device
	input.Upstream = portal.AppRouteUpstream{Host: candidate.Address.String(), Port: opts.port, Scheme: scheme, Insecure: opts.insecure}
	created, err := createWithLabel(ctx, svc, &input, opts)
	if err != nil {
		return withHostnameHint(err, suffix)
	}
	result := exposeResult{Route: *created, URL: routeURL(*created), Lease: string(lease), Checks: checks, Network: &candidate, Gateway: overview.Gateways}
	if opts.noPublish {
		result.Published = &publishOutcome{Reason: "--no-publish"}
	} else {
		result.Published = publishAfterChange(ctx, svc)
	}
	target := exposeTarget{routeID: created.Id.String(), host: candidate.Address, port: opts.port, hostname: created.Hostname}
	if test != nil {
		test.server.SetAudience(created.Hostname)
	}

	if opts.service {
		unit, err := host.install(ctx, target)
		if err != nil {
			// Nothing would keep the route alive or remove it later: take it back.
			_ = svc.remove(context.WithoutCancel(ctx), target.routeID, false)
			return &clierr.Error{Exit: clierr.ExitError, Code: "agent_install_failed", Message: msg.T("agent_install_failed", err), Err: err}
		}
		result.Agent = unit
		if err := saveRecord(exposeRecord{
			RouteID: target.routeID, Hostname: created.Hostname, URL: result.URL, Kind: kindService,
			Upstream: target.address(), Device: device, CreatedAt: time.Now().UTC(), Agent: unit,
		}); err != nil {
			cmdutil.Status(f.IOStreams, "%s", msg.T("record_failed", err))
		}
	}

	printer, err := f.Printer()
	if err != nil {
		return err
	}
	if err := printer.Print(result, func(t *output.Table) {
		t.Field(msg.T("label_url"), result.URL)
		t.Field(msg.T("label_upstream"), fmt.Sprintf("%s://%s:%d", scheme, candidate.Address, opts.port))
		t.Field(msg.T("label_works_on"), reachableFrom(created.Ingress))
		t.Field(msg.T("label_access"), describeAccess(*created))
		switch {
		case result.Published.Done:
			t.Field(msg.T("label_published"), msg.T("published_version", result.Published.Version))
		default:
			t.Field(msg.T("label_published"), msg.T("published_no", result.Published.Reason))
		}
		if result.Agent != nil {
			t.Field(msg.T("label_kind"), msg.T("kind_permanent", result.Agent.Manager, result.Agent.Name))
			t.Field(msg.T("label_agent_file"), result.Agent.Path)
			t.Field(msg.T("label_stop"), "hsulab expose stop "+created.HostnameLabel)
		} else {
			t.Field(msg.T("label_kind"), msg.T("kind_temporary"))
			t.Field(msg.T("label_stop"), msg.T("stop_temporary", created.HostnameLabel))
		}
		if test != nil {
			t.Field(msg.T("label_test_page"), result.URL+"/  (JSON: "+result.URL+"/api/whoami)")
		}
		t.Field(msg.T("label_route_id"), created.Id.String())
	}); err != nil {
		return err
	}
	if opts.service {
		cmdutil.Status(f.IOStreams, "%s", msg.T("agent_keeps", result.URL, created.HostnameLabel))
		return nil
	}
	return runTemporary(ctx, f, svc, target, checks.LocalListening, opts.host == "")
}

func parseProtocol(protocol string) (portal.AppRouteUpstreamScheme, bool, error) {
	switch strings.ToLower(protocol) {
	case "http":
		return portal.AppRouteUpstreamSchemeHttp, false, nil
	case "https":
		return portal.AppRouteUpstreamSchemeHttps, false, nil
	case "ws":
		return portal.AppRouteUpstreamSchemeHttp, true, nil
	case "wss":
		return portal.AppRouteUpstreamSchemeHttps, true, nil
	}
	return "", false, clierr.UsageError("%s", msg.T("bad_protocol"))
}

// chooseUpstream picks the address the gateway should connect to and explains failures.
func chooseUpstream(overview *portal.AppRoutesOverview, host string) (netcheck.Candidate, error) {
	cidrs := map[string]string{}
	for _, n := range overview.Networks {
		cidrs[n.Cidr] = n.Label
	}
	networks := netcheck.ParseNetworks(cidrs)
	approvedList := make([]string, 0, len(networks))
	for _, n := range networks {
		approvedList = append(approvedList, n.Prefix.String())
	}
	if host != "" {
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return netcheck.Candidate{}, clierr.UsageError("%s", msg.T("host_not_ip"))
		}
		c := netcheck.Classify("", ip.Unmap(), networks, overview.AllowAnyUpstream)
		if !c.Approved {
			return c, &clierr.Error{
				Exit: clierr.ExitInvalid, Code: "network_not_approved",
				Message: msg.T("host_not_approved", ip), Hint: approvedHint(approvedList),
				Details: map[string]any{"approvedNetworks": approvedList},
			}
		}
		return c, nil
	}
	candidates, err := netcheck.LocalCandidates(networks, overview.AllowAnyUpstream)
	if err != nil {
		return netcheck.Candidate{}, err
	}
	if len(candidates) == 0 || !candidates[0].Approved {
		local := make([]string, 0, len(candidates))
		for _, c := range candidates {
			local = append(local, c.Address.String())
		}
		return netcheck.Candidate{}, &clierr.Error{
			Exit: clierr.ExitInvalid, Code: "not_reachable_network",
			Message: msg.T("no_reachable_address"), Hint: noReachableHint(approvedList),
			Details: map[string]any{"localAddresses": local, "approvedNetworks": approvedList},
		}
	}
	return candidates[0], nil
}

func checkReachable(ctx context.Context, f *cmdutil.Factory, svc service, c netcheck.Candidate, opts *exposeOptions,
	scheme portal.AppRouteUpstreamScheme, websocket bool, checks *reachability,
) error {
	if opts.host == "" {
		checks.LocalListening = netcheck.Listening(ctx, c.Address, opts.port)
		if !checks.LocalListening {
			// Not an error: the route is created and the service may start later. The gateway
			// check needs a listener, so it is skipped.
			checks.LoopbackOnly = netcheck.ListeningLoopbackOnly(ctx, c.Address, opts.port)
			checks.ProbeSkipped = "nothing listens yet"
			if checks.LoopbackOnly {
				cmdutil.Status(f.IOStreams, "%s", msg.T("loopback_only_warning", opts.port, c.Address))
			}
			return nil
		}
	}
	if !anyOnline(ctx, svc) {
		return &clierr.Error{
			Exit: clierr.ExitError, Code: "no_gateway_online",
			Message: msg.T("no_gateway_online"),
			Hint:    msg.T("hint_no_gateway_online"),
		}
	}
	cmdutil.Status(f.IOStreams, "%s", msg.T("probing", c.Address, opts.port))
	probe, err := svc.probe(ctx, portal.GatewayProbeInput{
		Host: c.Address.String(), Port: opts.port, Scheme: portal.GatewayProbeInputScheme(scheme),
		Insecure: &opts.insecure, Path: &opts.path, Websocket: &websocket,
	}, 10*time.Second)
	if errors.Is(err, errProbeUnsupported) {
		checks.ProbeSkipped = "the Portal does not support gateway probes yet"
		cmdutil.Status(f.IOStreams, "%s", msg.T("probe_unsupported_warning"))
		return nil
	}
	if err != nil {
		return err
	}
	checks.GatewayProbe = probe
	if !reachable(probe, websocket) {
		return &clierr.Error{
			Exit: clierr.ExitInvalid, Code: "gateway_cannot_reach",
			Message: msg.T("gateway_cannot_reach", c.Address, opts.port, wsNote(websocket)),
			Hint:    msg.T("hint_probe", probeHint(probe)),
			Details: probe,
		}
	}
	return nil
}

func wsNote(websocket bool) string {
	if websocket {
		return msg.T("with_websocket")
	}
	return ""
}

// createWithLabel creates the route, generating labels until one is free when none was given.
func createWithLabel(ctx context.Context, svc service, input *portal.AppRouteInput, opts *exposeOptions) (*portal.AppRoute, error) {
	attempts := 1
	if opts.subdomain == "" {
		attempts = 5
	}
	for i := range attempts {
		label := opts.subdomain
		if label == "" {
			generated, err := names.Label()
			if err != nil {
				return nil, err
			}
			label = generated
		}
		input.HostnameLabel = strings.ToLower(label)
		input.Name = opts.name
		if input.Name == "" {
			input.Name = input.HostnameLabel
		}
		created, err := svc.create(ctx, *input)
		if api.IsCode(err, "hostname_exists") && i < attempts-1 {
			continue
		}
		return created, err
	}
	return nil, errors.New("could not find a free hostname label")
}

// publishAfterChange publishes the gateway configuration. A refusal is reported, not fatal:
// the route is saved and can be published later with `hsulab route publish`.
func publishAfterChange(ctx context.Context, svc service) *publishOutcome {
	overview, err := svc.overview(ctx)
	if err != nil {
		return &publishOutcome{Reason: err.Error()}
	}
	var expected *int
	if overview.Published != nil {
		expected = &overview.Published.Version
	}
	published, err := svc.publish(ctx, expected)
	switch {
	case err == nil:
		return &publishOutcome{Done: true, Version: published.Version}
	case api.IsCode(err, "others_pending"):
		return &publishOutcome{Reason: "someone else has unpublished changes; an administrator must publish"}
	default:
		return &publishOutcome{Reason: err.Error()}
	}
}

// exposeUsage answers a bare `hsulab expose`.
func exposeUsage() error {
	return &clierr.Error{
		Exit: clierr.ExitUsage, Code: "usage",
		Message: msg.T("which_port"),
		Hint:    msg.T("hint_expose_usage"),
	}
}

func approvedHint(approved []string) string {
	if len(approved) == 0 {
		return msg.T("hint_none_approved")
	}
	return msg.T("hint_approved", strings.Join(approved, ", "))
}

func noReachableHint(approved []string) string {
	if len(approved) == 0 {
		return msg.T("hint_no_reachable_any")
	}
	return msg.T("hint_no_reachable", strings.Join(approved, ", "))
}

// reachableFrom says where an ingress's URL works.
func reachableFrom(ingress portal.AppRouteIngress) string {
	if ingress == portal.AppRouteIngressWAN {
		return msg.T("reach_wan")
	}
	return msg.T("reach_internal")
}
