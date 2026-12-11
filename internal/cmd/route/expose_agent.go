package route

import (
	"context"
	"errors"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/agentunit"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// agentUnit is the background agent installed for one kept `hsulab service` route.
type agentUnit = agentunit.Unit

// agentHost installs the route agents for the current user; the generic installer lives in agentunit.
type agentHost struct {
	agentunit.Host
}

// currentAgentHost describes this computer; replaced in tests.
var currentAgentHost = func() (*agentHost, error) {
	h, err := agentunit.Current()
	if errors.Is(err, agentunit.ErrUnsupported) {
		return nil, errors.New(msg.T("agent_unsupported", runtime.GOOS))
	}
	if err != nil {
		return nil, err
	}
	return &agentHost{Host: *h}, nil
}

var unsafeName = regexp.MustCompile(`[^a-z0-9-]+`)

// agentLabel is the per-route part of every name: the route's hostname label.
func agentLabel(hostname string) string {
	label, _, _ := strings.Cut(strings.ToLower(hostname), ".")
	label = strings.Trim(unsafeName.ReplaceAllString(label, "-"), "-")
	if label == "" {
		label = "route"
	}
	return label
}

// exposeSpec describes the agent of a route: `hsulab service agent` with the route's identity and upstream.
func exposeSpec(t exposeTarget) agentunit.Spec {
	return agentunit.Spec{
		Kind: "expose", Label: agentLabel(t.hostname), Description: "hsulab service " + t.hostname,
		Args: []string{"service", "agent", "--route", t.routeID, "--hostname", t.hostname, "--host", t.host.String(), "--port", strconv.Itoa(t.port)},
	}
}

// unitFor names the agent for a route on this host.
func (h *agentHost) unitFor(hostname string) *agentUnit {
	return h.UnitFor(agentunit.Spec{Kind: "expose", Label: agentLabel(hostname)})
}

// definition renders the plist, unit file or task XML of a route's agent.
func (h *agentHost) definition(t exposeTarget, unit *agentUnit) ([]byte, error) {
	return h.Definition(exposeSpec(t), unit)
}

// install writes the route agent's definition and starts it now and at every sign-in.
func (h *agentHost) install(ctx context.Context, t exposeTarget) (*agentUnit, error) {
	unit, err := h.Install(ctx, exposeSpec(t))
	switch {
	case errors.Is(err, agentunit.ErrInstalled):
		return nil, errors.New(msg.T("agent_exists", h.unitFor(t.hostname).Path, agentLabel(t.hostname)))
	case err != nil && h.Goos == "windows" && agentunit.AccessDenied(err):
		return nil, &clierr.Error{
			Exit: clierr.ExitForbidden, Code: "agent_not_permitted",
			Message: msg.T("task_access_denied", h.unitFor(t.hostname).Name), Hint: msg.T("hint_task_access_denied", t.port), Err: err,
		}
	}
	return unit, err
}

// refreshOwnDefinition rewrites this route agent's own definition when the release renders it differently. It is
// called by the agent process itself; a definition that does not exist (a hand-started agent) is left alone.
func refreshOwnDefinition(t exposeTarget) (bool, error) {
	host, err := currentAgentHost()
	if err != nil {
		return false, err
	}
	return host.Refresh(exposeSpec(t))
}
