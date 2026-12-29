package route

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

// UpstreamText is where a route forwards to: scheme://host:port, or the Connect machine service.
func UpstreamText(r portal.AppRoute) string {
	switch {
	case r.Upstream != nil:
		return fmt.Sprintf("%s://%s:%d", r.Upstream.Scheme, r.Upstream.Host, r.Upstream.Port)
	case r.Machine != nil:
		return "connect:" + r.Machine.MachineId.String() + "/" + r.Machine.Service
	}
	return "-"
}

// Via is how a self-hosted service is reached: "direct" (the gateway connects to an address) or
// "connect" (through HsuLab Connect to a machine's declared service).
func Via(r portal.AppRoute) string {
	if r.Machine != nil {
		return "connect"
	}
	return "direct"
}

// appIDBySlug resolves an application slug to its ID, for routes named by the app they serve.
func (s service) appIDBySlug(ctx context.Context, slug string) (string, bool) {
	var apps []struct {
		ID   string `json:"id"`
		Slug string `json:"slug"`
		// RouteApplicationID: a sign-in app linked to a route is part of the route's app.
		RouteApplicationID *string `json:"routeApplicationId"`
	}
	if err := s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: "/api/v1/admin/apps"}, &apps); err != nil {
		return "", false
	}
	for _, a := range apps {
		if a.Slug == slug {
			if a.RouteApplicationID != nil && *a.RouteApplicationID != "" {
				return *a.RouteApplicationID, true
			}
			return a.ID, true
		}
	}
	return "", false
}

// Overview returns the routes the caller can see, for other commands (hsulab app).
func Overview(ctx context.Context, f *cmdutil.Factory) (*portal.AppRoutesOverview, error) {
	svc, err := portalService(f)
	if err != nil {
		return nil, err
	}
	return svc.overview(ctx)
}

// Hosted holds the flags of `hsulab app create --kind hosted`: the route a self-hosted service gets.
// The access flags (--role, --directory-role, --listed, --category) are shared with the other
// kinds, which read them through the accessors below.
type Hosted struct {
	access      accessFlags
	via         string
	upstream    string
	machine     string
	service     string
	connectMode string
	subdomain   string
	zone        string
	insecure    bool
}

// RegisterHosted adds the self-hosted service and access flags to cmd.
func RegisterHosted(cmd *cobra.Command) *Hosted {
	h := &Hosted{}
	h.access.register(cmd, true)
	flags := cmd.Flags()
	flags.StringVar(&h.via, "via", "connect", "hosted: direct (直接連線: an address the gateway connects to) or connect (HsuLab Connect: a machine's service)")
	flags.StringVar(&h.upstream, "upstream", "", "hosted --via direct: the service's HOST:PORT, an IP address or an in-cluster Service <svc>.<ns>.svc")
	flags.StringVar(&h.machine, "machine", "", "hosted --via connect: machine name or ID (see hsulab connect machine list)")
	flags.StringVar(&h.service, "service", "", "hosted --via connect: the service name the machine declares")
	flags.StringVar(&h.connectMode, "connect-mode", "auto", "hosted --via connect: auto (自動), direct (直連) or relay (經中繼)")
	flags.StringVar(&h.subdomain, "subdomain", "", "hosted: hostname label (default: --slug)")
	flags.StringVar(&h.zone, "zone", "member", "hosted: member (<name>.<prefix>.apps.hsulab.net under your personal prefix, owned by you; the default for everyone, administrators included), lab (<name>.apps.hsulab.net) or infra (<name>.infra.hsulab.net, always wan); lab and infra are for administrators")
	flags.BoolVar(&h.insecure, "insecure", false, "hosted --via direct: accept an invalid upstream TLS certificate")
	_ = cmd.RegisterFlagCompletionFunc("via", cobra.FixedCompletions([]string{"direct", "connect"}, cobra.ShellCompDirectiveNoFileComp))
	_ = cmd.RegisterFlagCompletionFunc("zone", cobra.FixedCompletions([]string{"member", "lab", "infra"}, cobra.ShellCompDirectiveNoFileComp))
	_ = cmd.RegisterFlagCompletionFunc("connect-mode", cobra.FixedCompletions([]string{"auto", "direct", "relay"}, cobra.ShellCompDirectiveNoFileComp))
	return h
}

// Roles are the --role values; DirectoryRoles, Listed and Category the directory flags.
func (h *Hosted) Roles() []string          { return h.access.roles }
func (h *Hosted) DirectoryRoles() []string { return h.access.directoryRoles }
func (h *Hosted) Listed() bool             { return h.access.listed }
func (h *Hosted) Category() string         { return h.access.category }

// HostedOnlyFlags are flags that only make sense for --kind hosted.
var HostedOnlyFlags = []string{
	"via", "upstream", "machine", "service", "connect-mode", "subdomain", "zone", "insecure",
	"access", "member-id", "externals", "allow", "ingress", "rule", "token-header",
}

// HostedCreated is what `app create --kind hosted` prints.
type HostedCreated struct {
	Route         portal.AppRoute `json:"route"`
	URL           string          `json:"url"`
	Via           string          `json:"via"`
	ApplicationID string          `json:"applicationId"`
	Published     *publishOutcome `json:"published"`
}

// Create creates the route of a self-hosted service. protocol is http or https (direct only).
func (h *Hosted) Create(cmd *cobra.Command, f *cmdutil.Factory, name, slug, protocol string) (*HostedCreated, error) {
	ctx := cmd.Context()
	svc, err := portalService(f)
	if err != nil {
		return nil, err
	}
	overview, err := svc.overview(ctx)
	if err != nil {
		return nil, err
	}
	input := portal.AppRouteInput{Name: name, Enabled: true}
	if err := h.access.apply(&input); err != nil {
		return nil, err
	}
	label := h.subdomain
	if label == "" {
		label = slug
	}
	if label == "" {
		return nil, clierr.UsageError("%s", msg.T("hosted_needs_subdomain"))
	}
	zone, err := parseZone(h.zone)
	if err != nil {
		return nil, err
	}
	input.Zone = &zone
	if zone == portal.AppRouteInputZoneINFRA {
		// Infrastructure names are public only; an explicit --ingress internal is a mistake.
		if cmd.Flags().Changed("ingress") && *input.Ingress != portal.AppRouteInputIngressWAN {
			return nil, clierr.UsageError("%s", msg.T("infra_wan_only"))
		}
		wan := portal.AppRouteInputIngressWAN
		input.Ingress = &wan
	}
	suffix := routeParent(overview, string(*input.Ingress), string(zone), "")
	if input.HostnameLabel, err = labelFromSubdomain(label, suffix); err != nil {
		return nil, err
	}
	switch strings.ToLower(h.via) {
	case "direct":
		if h.machine != "" || h.service != "" {
			return nil, clierr.UsageError("%s", msg.T("direct_no_machine"))
		}
		host, port, err := parseUpstream(h.upstream, "--upstream")
		if err != nil {
			return nil, err
		}
		if protocol == "" {
			protocol = "http"
		}
		scheme, _, err := parseProtocol(protocol)
		if err != nil {
			return nil, err
		}
		input.Upstream = &portal.AppRouteUpstream{Scheme: scheme, Host: host, Port: port, Insecure: h.insecure}
	case "connect":
		if h.upstream != "" || h.insecure || protocol != "" {
			return nil, clierr.UsageError("%s", msg.T("connect_no_upstream"))
		}
		target, err := h.machineTarget(ctx, f)
		if err != nil {
			return nil, err
		}
		input.Machine = target
	default:
		return nil, clierr.UsageError("%s", msg.T("bad_via"))
	}
	created, err := svc.create(ctx, input)
	if err != nil {
		if input.Upstream != nil {
			err = explainUpstreamError(err, input.Upstream.Host)
		}
		return nil, withHostnameHint(err, suffix)
	}
	if input.Upstream != nil && isServiceName(input.Upstream.Host) {
		warnNotServed(ctx, f, svc, created.Id.String(), created.Upstream.Host)
	}
	return &HostedCreated{
		Route: created.AppRoute, URL: routeURL(created.AppRoute), Via: Via(created.AppRoute),
		ApplicationID: created.ApplicationId.String(), Published: applied(created),
	}, nil
}

// machineTarget resolves --machine and checks that it declares --service.
func (h *Hosted) machineTarget(ctx context.Context, f *cmdutil.Factory) (*portal.AppRouteMachineTarget, error) {
	if h.machine == "" || h.service == "" {
		return nil, clierr.UsageError("%s", msg.T("connect_needs_machine"))
	}
	mode := portal.AppRouteMachineTargetMode(strings.ToUpper(h.connectMode))
	if mode == "RELAY" {
		mode = portal.AppRouteMachineTargetModeTUNNEL // the API's name for 經中繼
	}
	if !mode.Valid() {
		return nil, clierr.UsageError("%s", msg.T("bad_connect_mode"))
	}
	client, err := connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal))
	if err != nil {
		return nil, err
	}
	var id uuid.UUID
	if parsed, err := uuid.Parse(h.machine); err == nil {
		id = parsed
	} else {
		name := h.machine
		resp, err := client.GetMachineByNameWithResponse(ctx, &connectapi.GetMachineByNameParams{Name: name})
		if err != nil {
			return nil, err
		}
		if resp.JSON200 == nil {
			return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "machine_not_found", Message: msg.T("no_machine", h.machine), Hint: msg.T("hint_machine_list")}
		}
		id = resp.JSON200.Id
	}
	detail, err := client.GetMachineWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if detail.JSON200 == nil {
		return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "machine_not_found", Message: msg.T("no_machine", h.machine), Hint: msg.T("hint_machine_list")}
	}
	names := make([]string, 0, len(detail.JSON200.Services))
	for _, s := range detail.JSON200.Services {
		if s.Name == h.service {
			return &portal.AppRouteMachineTarget{MachineId: id, Service: h.service, Mode: mode}, nil
		}
		names = append(names, s.Name)
	}
	e := &clierr.Error{Exit: clierr.ExitNotFound, Code: "service_not_found", Message: msg.T("no_service", h.service, detail.JSON200.Name)}
	if len(names) > 0 {
		e.Hint = msg.T("hint_services", strings.Join(names, ", "))
	} else {
		e.Hint = msg.T("hint_no_services")
	}
	return nil, e
}
