package forward

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// routeRef is one public route this machine serves: the service it names and that service's port.
type routeRef struct {
	service string
	port    int
}

// AttachRoute records a route the relay attached to this machine (RouteAttach, PROTOCOL.md 8.7). A later
// attach with the same route ID replaces it.
func (m *Manager) AttachRoute(routeID, service string, port int) {
	if routeID == "" || service == "" || port < 1 || port > 65535 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.routes == nil {
		m.routes = map[string]routeRef{}
	}
	m.routes[routeID] = routeRef{service: service, port: port}
}

// DetachRoute forgets a route (RouteDetach).
func (m *Manager) DetachRoute(routeID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.routes, routeID)
}

// serveHTTPRoute answers one HTTP_ROUTE stream from the relay. The relay has already removed the
// X-HsuLab-Route header and sent the request head; the rest of the stream is the HTTP exchange, which is
// spliced to the local service. Public traffic needs the service to be publicRoute in the verified policy
// (D12) and the route not unpublished by a reduction. There is no Noise handshake: the route is public.
func (m *Manager) serveHTTPRoute(ctx context.Context, st transport.Stream, hdr *controlv1.StreamHeader, ready func()) {
	m.mu.Lock()
	ref, ok := m.routes[hdr.GetRouteId()]
	m.mu.Unlock()
	if !ok {
		_ = st.Close()
		return
	}
	// The port comes from the signed policy. A relay that names another port is refused, not obeyed.
	port, published := m.cfg.Policy.ServicePort(ref.service)
	if !published || port != ref.port {
		m.refused(slog.LevelWarn, "route refused", "reason", "route_port_mismatch")
		_ = st.Close()
		return
	}
	target := policystore.Target{Service: ref.service, Port: port}
	if d := m.cfg.Policy.Authorize(m.nowFunc(), policystore.Requester{}, policystore.KindHTTPRoute, target); !d.Allowed {
		m.refused(slog.LevelInfo, "route refused", "reason", d.Reason)
		_ = st.Close()
		return
	}
	local, err := m.dialFn(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		m.cfg.Log.Info("route service not listening")
		_ = st.Close()
		return
	}
	_ = st.SetDeadline(time.Time{})
	ready()
	sp := &splice{target: target, kind: policystore.KindHTTPRoute, local: local, peer: st}
	m.spMu.Lock()
	m.splices[sp] = struct{}{}
	m.spMu.Unlock()
	m.active.Add(1)
	defer func() {
		m.active.Add(-1)
		m.spMu.Lock()
		delete(m.splices, sp)
		m.spMu.Unlock()
	}()
	spliceDuplex(asDuplex(local), st)
	sp.kill()
}
