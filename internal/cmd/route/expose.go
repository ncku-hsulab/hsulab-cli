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
	temporary bool
	test      bool
	via       string
	yes       bool
	// ingressSet is true when --ingress was given (the default may fall back, a choice may not).
	ingressSet bool
	access     accessFlags
}

// NewServiceCmd returns `hsulab service`. `hsulab expose` is its alias for a temporary service: called by that
// name, it runs with --temporary.
func NewServiceCmd(f *cmdutil.Factory) *cobra.Command {
	opts := &exposeOptions{}
	cmd := &cobra.Command{
		Use:     "service <port>",
		Aliases: []string{"expose"},
		Short:   "Publish a service on this computer through the lab gateway",
		Long: `Give a service running on this computer an HTTPS address through the lab gateway.

  hsulab service 8080               kept: a background agent keeps it
  hsulab service 8080 --temporary   until Ctrl-C (like a tunnel)
  hsulab service --test             try it with a built-in "who am I" page (temporary)
  hsulab service list               what this computer publishes
  hsulab service stop <name>        delete one (and stop its agent)

` + "`hsulab expose <port>`" + ` is the same as ` + "`hsulab service <port> --temporary`" + `.

Kept (default). The route stays, and a background agent for your user (launchd on macOS, a
systemd user unit on Linux, a Task Scheduler task on Windows; no administrator rights) reports
"last seen" to the Portal. The route survives the computer being off; the agent removes itself
when the route is deleted on the web. Stop it with ` + "`hsulab service stop`" + `.

Temporary (--temporary). The command stays in the foreground, prints the URL and reports when
the service comes up or stops answering; if nothing listens yet it waits instead of failing.
Ctrl-C deletes the route. If the computer sleeps or the process dies, the Portal deletes the
route about two minutes after the last heartbeat. If someone deletes the route on the web,
the command says so and exits with status 7; it never creates the route again.

Where the URL works (--ingress):
  wan (default)       https://<name>.<prefix>.apps.hsulab.net, on the public internet
  internal            https://<name>.<prefix>.int.hsulab.net, only on the lab network or VPN
<prefix> is your personal prefix, your username by default.
(When the Portal has no public entrypoint, the default falls back to internal and says so.)

Who may open it (--access):
  sso (default)       anyone signed in to HsuLab
  --member-id UUID    named members, repeat for each including yourself
  external            invited external users subject to email rules
  roles --role X      only people with role X (repeat --role for more)
  public              anyone, without signing in

The hostname comes from --subdomain: --subdomain notebook gives notebook.<prefix>.apps.hsulab.net.
Without it the hostname is random, a "<word>-<8 hex>" label such as heron-0c41f7aa. --name sets
only the display name shown in the Portal and the app directory, never the URL.

How the gateway reaches the service (--via):
  auto                HsuLab Connect when this computer is an enrolled machine (hsulab connect machine
                      add) and --host is not given, otherwise a direct connection
  connect (default)   through this computer's hsulabd and the Connect relay: works behind NAT
                      and for services bound to 127.0.0.1. The CLI signs the port as a public
                      service in the machine's policy (an expose-<port> service, removed again
                      when the service stops) with this computer's device key.
  direct (--host)     the gateway connects to this computer's address (below)

Direct: before creating anything, the CLI picks this computer's address inside a network the Portal
approved for upstreams, checks that the port accepts connections on that address (a service
bound only to 127.0.0.1 cannot be reached: bind it to 0.0.0.0), and asks the gateway to
connect. WebSocket upgrades are proxied; --protocol ws also checks the upgrade handshake.

The gateway passes the public hostname as the Host header, which development servers and frameworks with
a host allowlist refuse. When the service answers, the CLI asks it for / with that hostname and warns with
the setting to change; it never edits your project. A temporary service is asked again after a restart.

JSON output has "warnings" (code, message, fix, docs) and "app": the host, public URL, and the issuer,
audience and key URL for verifying the signed X-HsuLab-Identity header. With --access public nobody has
to sign in, so most requests have no identity.

--test starts a small web server on a free port and publishes it temporarily. Its page shows
who the gateway says you are, the identity headers your service would receive, and whether
the signed X-HsuLab-Identity header verifies; /api/whoami returns the same as JSON.`,
		Example: `  # Jupyter on port 8888, until Ctrl-C, for anyone signed in to HsuLab
  hsulab service 8888 --temporary

  # The same, but only reachable on the lab network or VPN
  hsulab service 8888 --temporary --ingress internal

  # A fixed name, only for lab members, kept running in the background
  hsulab service 3000 --subdomain notebook --access roles --role member

  # See what your service would receive from the gateway
  hsulab service --test

  # HTTPS upstream with a self-signed certificate
  hsulab service 8443 --via direct --protocol https --insecure

  hsulab service list
  hsulab service stop notebook`,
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
			if opts.host != "" && !cmd.Flags().Changed("via") {
				opts.via = viaDirect
			}
			// `hsulab expose` is the temporary form; the test page is always temporary.
			if cmd.CalledAs() == "expose" || opts.test {
				opts.temporary = true
			}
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
	flags.StringVar(&opts.subdomain, "subdomain", "", "name in the URL, e.g. notebook → notebook.<prefix>.apps.hsulab.net (default: generated, e.g. heron-0c41f7aa)")
	flags.StringVar(&opts.host, "host", "", "upstream IP address (default: this machine's address in an approved network)")
	flags.StringVar(&opts.name, "name", "", "display name in the Portal and app directory only; the URL comes from --subdomain (default: the hostname label)")
	flags.StringVar(&opts.path, "probe-path", "/", "path requested when probing the service")
	flags.BoolVar(&opts.insecure, "insecure", false, "accept an invalid TLS certificate from an https upstream")
	flags.BoolVar(&opts.noPublish, "no-publish", false, "no effect: route changes take effect when they are saved")
	_ = flags.MarkHidden("no-publish")
	flags.BoolVar(&opts.skipProbe, "skip-probe", false, "skip the local and gateway reachability checks")
	flags.BoolVar(&opts.disabled, "disabled", false, "create the route disabled")
	flags.BoolVar(&opts.temporary, "temporary", false, "stay in the foreground and delete the route on Ctrl-C instead of keeping it with a background agent (hsulab expose)")
	flags.BoolVar(&opts.test, "test", false, "publish a built-in \"who am I\" test page (no port needed; temporary)")
	flags.StringVar(&opts.via, "via", "connect", "how the gateway reaches the service: auto, connect (HsuLab Connect) or direct")
	flags.BoolVarP(&opts.yes, "yes", "y", false, "no effect: service does not ask, except to have a person review a machine's Connect permissions")
	_ = cmd.RegisterFlagCompletionFunc("via", cobra.FixedCompletions([]string{"auto", "connect", "direct"}, cobra.ShellCompDirectiveNoFileComp))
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
	Via       string                `json:"via"`
	Connect   *connectService       `json:"connect,omitempty"`
	// HostnameGenerated is true when the hostname label was random because --subdomain was not given.
	HostnameGenerated bool `json:"hostnameGenerated"`
	// App is what the app itself may need to be configured with.
	App appSettings `json:"app"`
	// Warnings are problems that did not stop publishing.
	Warnings []warning `json:"warnings"`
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
	// HostCheck says whether the service accepts the public hostname: ok, not_allowed, unknown or not_run.
	HostCheck string `json:"hostCheck"`
}

func runExpose(ctx context.Context, f *cmdutil.Factory, opts *exposeOptions) error {
	if opts.test {
		switch {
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
	// Your own service, under your personal prefix (namespace): said outright rather than left to the Portal's default.
	member := portal.AppRouteInputZoneMEMBER
	input := portal.AppRouteInput{Enabled: !opts.disabled, Zone: &member}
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

	// What `hsulab service` publishes is the caller's own service (MEMBER).
	suffix := routeParent(overview, string(*input.Ingress), "MEMBER", "")
	if opts.subdomain != "" {
		if opts.subdomain, err = labelFromSubdomain(opts.subdomain, suffix); err != nil {
			return err
		}
	}

	via, machineID, err := chooseVia(ctx, f, opts, scheme)
	if err != nil {
		return err
	}
	var candidate netcheck.Candidate
	if via == viaConnect {
		candidate = netcheck.Candidate{Address: netip.AddrFrom4([4]byte{127, 0, 0, 1}), Approved: true}
	} else if candidate, err = chooseUpstream(overview, opts.host); err != nil {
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
			opts.name = "hsulab service --test"
		}
	}
	checks := &reachability{}
	switch {
	case via == viaConnect:
		// hsulabd connects to 127.0.0.1; the gateway never connects to this computer.
		checks.LocalListening = netcheck.Listening(ctx, candidate.Address, opts.port)
		if !checks.LocalListening {
			checks.ProbeSkipped = "nothing listens yet"
		}
	case opts.skipProbe:
		checks.ProbeSkipped = "--skip-probe"
	default:
		if err := checkReachable(ctx, f, svc, candidate, opts, scheme, websocket, checks); err != nil {
			return err
		}
	}

	// A service host is prepared before the route exists, so an unsupported platform fails early.
	var host *agentHost
	if !opts.temporary {
		if host, err = currentAgentHost(); err != nil {
			return err
		}
	}
	lease := portal.Temporary
	if !opts.temporary {
		lease = portal.Service
	}
	device := deviceName()
	input.Lease, input.LeaseDevice = &lease, &device
	var published *connectService
	var created *routeChanged
	if via == viaConnect {
		if published, err = publishPort(ctx, f, machineID, opts.port); err != nil {
			return err
		}
		input.Machine = &portal.AppRouteMachineTarget{MachineId: machineUUID(published), Service: published.Service, Mode: portal.AppRouteMachineTargetModeAUTO}
		created, err = createConnectRoute(ctx, f, svc, &input, opts)
		if err != nil {
			unpublish(ctx, f, published, "")
			return withHostnameHint(err, suffix)
		}
	} else {
		input.Upstream = &portal.AppRouteUpstream{Host: candidate.Address.String(), Port: opts.port, Scheme: scheme, Insecure: opts.insecure}
		if created, err = createWithLabel(ctx, svc, &input, opts); err != nil {
			return withHostnameHint(err, suffix)
		}
	}
	result := exposeResult{Route: created.AppRoute, URL: routeURL(created.AppRoute), Lease: string(lease), Checks: checks, Gateway: overview.Gateways, Published: applied(created), Via: via, Connect: published, HostnameGenerated: opts.subdomain == "", App: svc.appSettings(created.AppRoute), Warnings: []warning{}}
	if via == viaDirect {
		result.Network = &candidate
	}
	target := exposeTarget{routeID: created.Id.String(), host: candidate.Address, port: opts.port, hostname: created.Hostname, scheme: string(scheme), connect: published}
	checks.HostCheck = hostCheckNotRun
	if checks.LocalListening && test == nil {
		var found []warning
		checks.HostCheck, found = checkHost(ctx, target.local(), created.Hostname)
		result.Warnings = append(result.Warnings, found...)
	}
	if test != nil {
		test.server.SetAudience(created.Hostname)
	}

	if !opts.temporary {
		unit, err := host.install(ctx, target)
		if err != nil {
			// Nothing would keep the route alive or remove it later: take it back.
			_ = svc.remove(context.WithoutCancel(ctx), target.routeID, false)
			unpublish(ctx, f, published, created.Hostname)
			return &clierr.Error{Exit: clierr.ExitError, Code: "agent_install_failed", Message: msg.T("agent_install_failed", err), Err: err}
		}
		result.Agent = unit
		if err := saveRecord(exposeRecord{
			RouteID: target.routeID, Hostname: created.Hostname, URL: result.URL, Kind: kindService,
			Upstream: target.address(), Device: device, CreatedAt: time.Now().UTC(), Agent: unit, Connect: published,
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
		t.Field(msg.T("label_access"), describeAccess(created.AppRoute))
		if !result.App.IdentityAvailable {
			t.Field(msg.T("label_identity"), msg.T("identity_public"))
		}
		t.Field(msg.T("label_works_on"), reachableFrom(created.Ingress))
		if published != nil {
			t.Field(msg.T("label_upstream"), msg.T("upstream_connect", published.MachineName, published.Service, opts.port))
		} else {
			t.Field(msg.T("label_upstream"), fmt.Sprintf("%s://%s:%d", scheme, candidate.Address, opts.port))
		}
		if !result.Published.Done {
			printApplied(t, result.Published)
		}
		if result.Agent != nil {
			t.Field(msg.T("label_kind"), msg.T("kind_permanent", result.Agent.Manager, result.Agent.Name))
			t.Field(msg.T("label_stop"), "hsulab service stop "+created.HostnameLabel)
		} else {
			t.Field(msg.T("label_kind"), msg.T("kind_temporary"))
			t.Field(msg.T("label_stop"), msg.T("stop_temporary", created.HostnameLabel))
		}
		if test != nil {
			t.Field(msg.T("label_test_page"), result.URL+"/  (JSON: "+result.URL+"/api/whoami)")
		}
		warningFields(t, result.Warnings)
	}); err != nil {
		return err
	}
	if !opts.temporary {
		cmdutil.Status(f.IOStreams, "%s", msg.T("agent_keeps", result.URL, created.HostnameLabel))
		return nil
	}
	err = runTemporary(ctx, f, svc, target, checks.LocalListening, opts.host == "")
	unpublish(ctx, f, published, created.Hostname)
	return err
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
func createWithLabel(ctx context.Context, svc service, input *portal.AppRouteInput, opts *exposeOptions) (*routeChanged, error) {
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

// printApplied shows whether a saved change is live at the gateway.
func printApplied(t *output.Table, o *publishOutcome) {
	if o.Done {
		t.Field(msg.T("label_published"), msg.T("published_version", o.Version))
		return
	}
	t.Field(msg.T("label_published"), msg.T("published_no", o.Reason))
}

// exposeUsage answers a bare `hsulab service`.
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
