// Package route implements `hsulab service` and `hsulab route`: Portal app routes that publish a
// service on this or another machine through the lab gateway.
package route

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

const basePath = "/api/v1/admin/app-routes"

// service is the typed surface of the Portal's app-route API used by the commands.
type service struct{ client *api.Client }

func (s service) overview(ctx context.Context) (*portal.AppRoutesOverview, error) {
	out := &portal.AppRoutesOverview{}
	return out, s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: basePath}, out)
}

// routeChanged is the Portal's answer to a create or update: the route and, since Gateway v2, the receipt
// of the change, which takes effect when it is saved.
type routeChanged struct {
	portal.AppRoute
	Receipt *portal.RouteChangeReceipt `json:"receipt,omitempty"`
}

// sync reads where the gateways stand. With a cursor from an earlier answer the Portal waits up to 20 s for
// a change; nil means nothing changed meanwhile.
func (s service) sync(ctx context.Context, since string) (*portal.GatewaySync, error) {
	req := api.Request{Method: http.MethodGet, Path: basePath + "/sync"}
	if since != "" {
		req.Query = url.Values{"since": {since}}
	}
	out := &portal.GatewaySync{}
	if err := s.client.Do(ctx, req, out); err != nil {
		return nil, err
	}
	if out.Cursor == "" {
		return nil, nil //nolint:nilnil // 204: nothing changed
	}
	return out, nil
}

func (s service) create(ctx context.Context, input portal.AppRouteInput) (*routeChanged, error) {
	out := &routeChanged{}
	return out, s.client.Do(ctx, api.Request{Method: http.MethodPost, Path: basePath, Body: input}, out)
}

// update sends a partial change. patch holds only the fields to change plus expectedRevision.
func (s service) update(ctx context.Context, id string, patch map[string]any) (*routeChanged, error) {
	out := &routeChanged{}
	return out, s.client.Do(ctx, api.Request{Method: http.MethodPatch, Path: basePath + "/" + id, Body: patch}, out)
}

// applied reports where a saved change stands at the gateway, from its receipt. Changes take effect when
// they are saved (Gateway v2); a missing configuration version means no gateway configuration exists yet.
// A route waiting for its HsuLab Connect machine is in no configuration until the machine confirms it.
func applied(r *routeChanged) *publishOutcome {
	if r.Status == portal.AppRouteStatusWaitingMachine {
		return &publishOutcome{Reason: msg.T("waiting_machine_reason")}
	}
	if r.Receipt == nil || r.Receipt.ConfigVersion == nil {
		return &publishOutcome{Reason: msg.T("not_applied_yet")}
	}
	return &publishOutcome{Done: true, Version: *r.Receipt.ConfigVersion}
}

// remove deletes a route. The Portal removes it from the gateway at once (only that removal is
// published); the answer says which configuration did, or that it is being retried.
func (s service) remove(ctx context.Context, id string, deleteSSO bool) error {
	_, err := s.removeRoute(ctx, id, deleteSSO)
	return err
}

func (s service) removeRoute(ctx context.Context, id string, deleteSSO bool) (*portal.RouteDeleted, error) {
	out := &portal.RouteDeleted{}
	return out, s.client.Do(ctx, api.Request{
		Method: http.MethodPost, Path: basePath + "/" + id + "/delete",
		Body: portal.DeleteAppRoute{DeleteSso: &deleteSSO},
	}, out)
}

// gatewayRemoval describes where a deleted route stands at the gateway.
func gatewayRemoval(d *portal.RouteDeleted) string {
	switch {
	case d.RemovalPending:
		return msg.T("removal_pending")
	case d.GatewayVersion != nil:
		return msg.T("gateway_removed", *d.GatewayVersion)
	}
	return msg.T("removal_never_published")
}

func (s service) linkSSO(ctx context.Context, id, applicationID string) error {
	return s.client.Do(ctx, api.Request{
		Method: http.MethodPost, Path: basePath + "/" + id + "/sso",
		Body: map[string]string{"applicationId": applicationID},
	}, nil)
}

func (s service) unlinkSSO(ctx context.Context, id string) error {
	return s.client.Do(ctx, api.Request{Method: http.MethodPost, Path: basePath + "/" + id + "/sso/unlink"}, nil)
}

func (s service) addNetwork(ctx context.Context, cidr, label string) (*portal.UpstreamNetwork, error) {
	out := &portal.UpstreamNetwork{}
	return out, s.client.Do(ctx, api.Request{
		Method: http.MethodPost, Path: basePath + "/networks",
		Body: portal.UpstreamNetworkInput{Cidr: cidr, Label: label},
	}, out)
}

func (s service) removeNetwork(ctx context.Context, id string) error {
	return s.client.Do(ctx, api.Request{Method: http.MethodPost, Path: basePath + "/networks/" + id + "/delete"}, nil)
}

// errProbeUnsupported means the Portal has no probe endpoint (older deployment).
var errProbeUnsupported = errors.New("the Portal does not support gateway probes")

// probe starts a probe and waits up to timeout for every gateway to answer.
func (s service) probe(ctx context.Context, req portal.GatewayProbeInput, timeout time.Duration) (*portal.GatewayProbe, error) {
	started := &portal.GatewayProbeAccepted{}
	err := s.client.Do(ctx, api.Request{Method: http.MethodPost, Path: basePath + "/probe", Body: req}, started)
	var e *clierr.Error
	if errors.As(err, &e) && e.Exit == clierr.ExitNotFound && e.Code != "not_found" {
		return nil, errProbeUnsupported
	}
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		current := &portal.GatewayProbe{}
		if err := s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: basePath + "/probe/" + started.Id.String()}, current); err != nil {
			return nil, err
		}
		if current.Status != "pending" || time.Now().After(deadline) {
			return current, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// reachable reports whether at least one gateway connected, and for WebSocket also upgraded.
func reachable(p *portal.GatewayProbe, websocket bool) bool {
	for _, r := range p.Results {
		if r.Tcp != "ok" {
			continue
		}
		if r.Tls != nil && *r.Tls == "invalid" {
			continue
		}
		if websocket && (r.Websocket == nil || *r.Websocket != "ok") {
			continue
		}
		return true
	}
	return false
}

// hint explains the most informative failure among the gateways' results.
func probeHint(p *portal.GatewayProbe) string {
	// The Portal knows more about some targets (a cluster Service that only admits the ingress
	// refuses the probe while the route works); its hint wins, ours is the fallback.
	if p.Hint != nil && strings.TrimSpace(*p.Hint) != "" {
		return *p.Hint
	}
	if len(p.Results) == 0 {
		return msg.T("probe_no_answer")
	}
	r := p.Results[0]
	switch {
	case r.Tcp == "refused":
		return msg.T("probe_refused")
	case r.Tcp == "timeout" || r.Tcp == "unreachable":
		return msg.T("probe_unreachable")
	case r.Tcp == "error":
		return msg.T("probe_blocked")
	case r.Tls != nil && *r.Tls == "invalid":
		return msg.T("probe_tls")
	case r.Websocket != nil && *r.Websocket != "ok":
		return msg.T("probe_websocket")
	}
	return msg.T("probe_generic")
}

// anyOnline reports whether a gateway agent can run probes.
func anyOnline(ctx context.Context, svc service) bool {
	overview, err := svc.overview(ctx)
	if err != nil {
		return true // let the probe request report the real error
	}
	for _, g := range overview.Gateways {
		if g.Online {
			return true
		}
	}
	return false
}
