// Package route implements `hsulab expose` and `hsulab route`: Portal app routes that publish a
// service on this or another machine through the lab gateway.
package route

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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

func (s service) create(ctx context.Context, input portal.AppRouteInput) (*portal.AppRoute, error) {
	out := &portal.AppRoute{}
	return out, s.client.Do(ctx, api.Request{Method: http.MethodPost, Path: basePath, Body: input}, out)
}

// update sends a partial change. patch holds only the fields to change plus expectedRevision.
func (s service) update(ctx context.Context, id string, patch map[string]any) (*portal.AppRoute, error) {
	out := &portal.AppRoute{}
	return out, s.client.Do(ctx, api.Request{Method: http.MethodPatch, Path: basePath + "/" + id, Body: patch}, out)
}

// remove deletes a route. The Portal removes it from the gateway at once (only that removal is
// published); the answer says which configuration did, or that it is being retried.
func (s service) remove(ctx context.Context, id string, deleteSSO bool) error {
	_, err := s.removeRoute(ctx, id, deleteSSO)
	return err
}

// routeDeleted is the Portal's answer; Legacy is set when an older Portal answered only
// {"ok":true} and the removal still needs `hsulab route publish`.
type routeDeleted struct {
	portal.RouteDeleted
	Legacy bool `json:"legacy,omitempty"`
}

func (s service) removeRoute(ctx context.Context, id string, deleteSSO bool) (*routeDeleted, error) {
	raw := map[string]json.RawMessage{}
	if err := s.client.Do(ctx, api.Request{
		Method: http.MethodPost, Path: basePath + "/" + id + "/delete",
		Body: portal.DeleteAppRoute{DeleteSso: &deleteSSO},
	}, &raw); err != nil {
		return nil, err
	}
	out := &routeDeleted{}
	if _, ok := raw["removalPending"]; !ok {
		out.Legacy = true
		return out, nil
	}
	_ = json.Unmarshal(raw["gatewayVersion"], &out.GatewayVersion)
	_ = json.Unmarshal(raw["removalPending"], &out.RemovalPending)
	return out, nil
}

// gatewayRemoval describes where a deleted route stands at the gateway.
func gatewayRemoval(d *routeDeleted) string {
	switch {
	case d.Legacy:
		return "this Portal publishes deletions separately: run `hsulab route publish`"
	case d.RemovalPending:
		return "being removed (the Portal retries within 30 seconds)"
	case d.GatewayVersion != nil:
		return fmt.Sprintf("已從閘道移除 — removed in gateway configuration v%d", *d.GatewayVersion)
	}
	return "was never published, nothing to remove"
}

func (s service) publish(ctx context.Context, expected *int) (*portal.PublishedGatewayConfig, error) {
	out := &portal.PublishedGatewayConfig{}
	return out, s.client.Do(ctx, api.Request{
		Method: http.MethodPost, Path: basePath + "/publish",
		Body: portal.PublishGatewayConfig{ExpectedVersion: expected},
	}, out)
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
	if len(p.Results) == 0 {
		return "no gateway answered in time"
	}
	r := p.Results[0]
	switch {
	case r.Tcp == "refused":
		return "the connection was refused: is the service listening on this address, not only on 127.0.0.1?"
	case r.Tcp == "timeout" || r.Tcp == "unreachable":
		return "the gateway cannot reach this address: check the host firewall and that the machine is on the lab network or VPN"
	case r.Tcp == "error":
		return "the gateway declined to connect (the address is blocked for gateways, e.g. the gateway's own host)"
	case r.Tls != nil && *r.Tls == "invalid":
		return "the upstream TLS certificate is not trusted: fix it or pass --insecure"
	case r.Websocket != nil && *r.Websocket != "ok":
		return "the service did not accept the WebSocket upgrade on the probe path; check --probe-path"
	}
	return "check the service and the host firewall"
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
