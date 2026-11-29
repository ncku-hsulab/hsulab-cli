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
	access    accessFlags
}

// NewExposeCmd returns `hsulab expose`.
func NewExposeCmd(f *cmdutil.Factory) *cobra.Command {
	opts := &exposeOptions{}
	cmd := &cobra.Command{
		Use:   "expose <port>",
		Short: "Publish a local service through the lab gateway",
		Long: `Create a Portal app route to a service on this machine and publish it.

Before creating anything the CLI checks the network position: it picks this machine's
address inside a network the Portal approved for upstreams, checks whether the port accepts
connections on that address (not only on 127.0.0.1), and asks the gateway to connect to it.
WebSocket upgrades are proxied for http and https routes; --protocol ws also verifies the
upgrade handshake through the gateway.

By default the route is temporary: the command stays in the foreground, prints the URL and
reports when the service comes up or stops answering (it waits when nothing listens yet).
Ctrl-C deletes the route. If this computer stops reporting, the Portal deletes the route
about two minutes after the last heartbeat. If the route is deleted on the web, the command
says so and exits with status 7; it never creates the route again.

--service keeps the route and installs a background agent for this user (a launchd agent on
macOS, a systemd user unit on Linux, a scheduled task on Windows; no administrator rights).
The agent reports "last seen" to the Portal and removes itself when the route is deleted on
the web; the route stays while the computer is off. See ` + "`hsulab expose list`" + ` and
` + "`hsulab expose stop`" + `.

The subdomain defaults to a generated "<word>-<8 hex>" label. Access defaults to any
signed-in Portal account (--access sso); use --access public or --access roles --role X.
Routes are internal (LAN/VPN) unless --ingress wan is given.`,
		Example: `  hsulab expose 8080
  hsulab expose 3000 --subdomain notebook --access roles --role member
  hsulab expose 8888 --service --subdomain jupyter
  hsulab expose 8443 --protocol https --insecure --name "Lab GPU dashboard"
  hsulab expose 9000 --protocol ws --rule /api=token --ingress wan`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			port, err := strconv.Atoi(args[0])
			if err != nil || port < 1 || port > 65535 {
				return clierr.UsageError("port must be a number between 1 and 65535")
			}
			opts.port = port
			return runExpose(cmd.Context(), f, opts)
		},
	}
	cmd.AddCommand(newExposeListCmd(f), newExposeStopCmd(f), newExposeAgentCmd(f))
	flags := cmd.Flags()
	flags.StringVar(&opts.protocol, "protocol", "http", "upstream protocol: http, https, ws or wss (ws/wss also verify WebSocket upgrades)")
	flags.StringVar(&opts.subdomain, "subdomain", "", "hostname label (default: generated, e.g. heron-0c41f7aa)")
	flags.StringVar(&opts.host, "host", "", "upstream IP address (default: this machine's address in an approved network)")
	flags.StringVar(&opts.name, "name", "", "display name (default: the hostname label)")
	flags.StringVar(&opts.path, "probe-path", "/", "path requested when probing the service")
	flags.BoolVar(&opts.insecure, "insecure", false, "accept an invalid TLS certificate from an https upstream")
	flags.BoolVar(&opts.noPublish, "no-publish", false, "save the route without publishing the gateway configuration")
	flags.BoolVar(&opts.skipProbe, "skip-probe", false, "skip the local and gateway reachability checks")
	flags.BoolVar(&opts.disabled, "disabled", false, "create the route disabled")
	flags.BoolVar(&opts.service, "service", false, "keep the route and run a background agent on this computer instead of staying in the foreground")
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
		return &clierr.Error{Exit: clierr.ExitError, Code: "gateway_not_configured", Message: "the Portal has no gateway configured for app routes"}
	}
	input := portal.AppRouteInput{Enabled: !opts.disabled}
	if err := opts.access.apply(&input); err != nil {
		return err
	}
	if *input.Ingress == portal.AppRouteInputIngressWAN && !overview.WanConfigured {
		return &clierr.Error{
			Exit: clierr.ExitInvalid, Code: "wan_ingress_not_configured",
			Message: "WAN ingress is not enabled on this Portal", Hint: "use --ingress internal, or ask an administrator",
		}
	}

	candidate, err := chooseUpstream(overview, opts.host)
	if err != nil {
		return err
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
		return err
	}
	result := exposeResult{Route: *created, URL: routeURL(*created), Lease: string(lease), Checks: checks, Network: &candidate, Gateway: overview.Gateways}
	if opts.noPublish {
		result.Published = &publishOutcome{Reason: "--no-publish"}
	} else {
		result.Published = publishAfterChange(ctx, svc)
	}
	target := exposeTarget{routeID: created.Id.String(), host: candidate.Address, port: opts.port, hostname: created.Hostname}

	if opts.service {
		unit, err := host.install(ctx, target)
		if err != nil {
			// Nothing would keep the route alive or remove it later: take it back.
			_ = svc.remove(context.WithoutCancel(ctx), target.routeID, false)
			return &clierr.Error{Exit: clierr.ExitError, Code: "agent_install_failed", Message: "could not install the background agent: " + err.Error(), Err: err}
		}
		result.Agent = unit
		if err := saveRecord(exposeRecord{
			RouteID: target.routeID, Hostname: created.Hostname, URL: result.URL, Kind: kindService,
			Upstream: target.address(), Device: device, CreatedAt: time.Now().UTC(), Agent: unit,
		}); err != nil {
			cmdutil.Status(f.IOStreams, "warning: could not record the exposure locally: %v", err)
		}
	}

	printer, err := f.Printer()
	if err != nil {
		return err
	}
	if err := printer.Print(result, func(t *output.Table) {
		t.Field("URL", result.URL)
		t.Field("Upstream", fmt.Sprintf("%s://%s:%d", scheme, candidate.Address, opts.port))
		t.Field("Access", describeAccess(*created))
		t.Field("Ingress", strings.ToLower(string(created.Ingress)))
		switch {
		case result.Published.Done:
			t.Field("Published", fmt.Sprintf("gateway configuration v%d", result.Published.Version))
		default:
			t.Field("Published", "no — "+result.Published.Reason)
		}
		if result.Agent != nil {
			t.Field("Agent", result.Agent.Manager+" "+result.Agent.Name)
			t.Field("Agent file", result.Agent.Path)
		} else {
			t.Field("Lease", "temporary (deleted on Ctrl-C, or ~2 minutes after this computer stops reporting)")
		}
		t.Field("Route ID", created.Id.String())
	}); err != nil {
		return err
	}
	if opts.service {
		cmdutil.Status(f.IOStreams, "The agent keeps %s and removes itself if the route is deleted on the web. Stop it with `hsulab expose stop %s`.", result.URL, created.HostnameLabel)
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
	return "", false, clierr.UsageError("--protocol must be http, https, ws or wss")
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
			return netcheck.Candidate{}, clierr.UsageError("--host must be an IP address (the Portal does not accept host names)")
		}
		c := netcheck.Classify("", ip.Unmap(), networks, overview.AllowAnyUpstream)
		if !c.Approved {
			return c, &clierr.Error{
				Exit: clierr.ExitInvalid, Code: "network_not_approved",
				Message: fmt.Sprintf("%s is not inside a network approved for upstreams", ip),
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
			Message: "this machine has no address inside a network the gateway may forward to",
			Hint:    "run this on a machine in an approved network (or connect its VPN), pass --host, or ask an administrator to approve the network",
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
				cmdutil.Status(f.IOStreams, "warning: port %d only listens on 127.0.0.1, so the gateway cannot reach it; bind the service to 0.0.0.0 or %s", opts.port, c.Address)
			}
			return nil
		}
	}
	if !anyOnline(ctx, svc) {
		return &clierr.Error{
			Exit: clierr.ExitError, Code: "no_gateway_online",
			Message: "no gateway agent is online to check the connection",
			Hint:    "ask an administrator to check the gateway, or pass --skip-probe to create the route anyway",
		}
	}
	cmdutil.Status(f.IOStreams, "Asking the gateway to connect to %s:%d…", c.Address, opts.port)
	probe, err := svc.probe(ctx, portal.GatewayProbeInput{
		Host: c.Address.String(), Port: opts.port, Scheme: portal.GatewayProbeInputScheme(scheme),
		Insecure: &opts.insecure, Path: &opts.path, Websocket: &websocket,
	}, 10*time.Second)
	if errors.Is(err, errProbeUnsupported) {
		checks.ProbeSkipped = "the Portal does not support gateway probes yet"
		cmdutil.Status(f.IOStreams, "warning: %s; only the local check ran", checks.ProbeSkipped)
		return nil
	}
	if err != nil {
		return err
	}
	checks.GatewayProbe = probe
	if !reachable(probe, websocket) {
		return &clierr.Error{
			Exit: clierr.ExitInvalid, Code: "gateway_cannot_reach",
			Message: fmt.Sprintf("the gateway could not reach %s:%d%s", c.Address, opts.port, wsNote(websocket)),
			Hint:    probeHint(probe) + "; --skip-probe creates the route anyway",
			Details: probe,
		}
	}
	return nil
}

func wsNote(websocket bool) string {
	if websocket {
		return " with a WebSocket upgrade"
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
