//go:build connect2

package mesh

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// EdgeSession is one authenticated gateway or terminal connection. The caller
// owns the underlying transport and supplies the trusted Portal origin keys.
type EdgeSession struct {
	kind    string
	keys    *keys.MeshKeys
	session transport.Session
	verify  func(*controlv1.MeshNeighbor, time.Time) (Enrollment, time.Time, error)
	mu      sync.RWMutex
	targets map[string]*edgeDestination
	running atomic.Bool
}

type (
	edgeRoute struct {
		id, service string
		port        uint16
	}
	edgeDestination struct {
		enrollment Enrollment
		grant      string
		routes     []edgeRoute
		ctx        context.Context
		cancel     context.CancelFunc
		expires    atomic.Int64
		timer      *time.Timer
		mu         sync.Mutex
		client     *EdgeClient
	}
)

func NewEdgeSession(kind string, key *keys.MeshKeys, s transport.Session, origin *directory.KeySet, v policy.Verifier) (*EdgeSession, error) {
	if key == nil || key.Identity == nil || s == nil || origin == nil || (kind != "gateway" && kind != "web-terminal") {
		return nil, errHandshake
	}
	local, err := key.Identity.PinnedKey()
	if err != nil {
		return nil, err
	}
	return &EdgeSession{kind: kind, keys: key, session: s, verify: func(n *controlv1.MeshNeighbor, now time.Time) (Enrollment, time.Time, error) {
		card, pin, until, e := policystore.VerifyEdgeTarget(n, local.ID, origin, v, now)
		ip, ok := protocol.ParseNodeIP(n.GetAddress())
		if e == nil && !ok {
			e = errHandshake
		}
		return Enrollment{card.Machine, pin, ip}, until, e
	}}, nil
}

// Run is the single writer of the destination table. No machine registration,
// report or directory-history frame is sent on a service connection.
func (e *EdgeSession) Run(ctx context.Context) error {
	if !e.running.CompareAndSwap(false, true) {
		return errHandshake
	}
	defer e.running.Store(false)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer e.replace(nil)
	st, err := e.session.OpenStream(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	stop := context.AfterFunc(ctx, func() { _ = st.Close() })
	defer stop()
	kind := controlv1.ClientKind_CLIENT_KIND_GATEWAY
	if e.kind == "web-terminal" {
		kind = controlv1.ClientKind_CLIENT_KIND_WEB_TERMINAL
	}
	if err = st.SetDeadline(time.Now().Add(clientstream.OpenTimeout)); err != nil {
		return err
	}
	hello := &controlv1.Hello{Kind: kind, ProtoVersion: 1, Caps: []string{"mesh"}}
	if err = core.WriteFrame(st, &controlv1.Envelope{Body: &controlv1.Envelope_Hello{Hello: hello}}); err != nil {
		return err
	}
	env, err := core.ReadFrame(st)
	if err != nil || env.GetWelcome().GetProtoVersion() != 1 {
		return errHandshake
	}
	var view *controlv1.MeshView
	var checked time.Time
	for {
		if err = st.SetDeadline(time.Now().Add(3 * transport.AppPingInterval)); err != nil {
			return err
		}
		env, err = core.ReadFrame(st)
		if err != nil {
			return err
		}
		switch body := env.Body.(type) {
		case *controlv1.Envelope_Ping:
			err = core.WriteFrame(st, &controlv1.Envelope{Body: &controlv1.Envelope_Pong{Pong: &controlv1.Pong{Nonce: body.Ping.GetNonce()}}})
			// The trusted Portal keys can rotate independently of routing
			// hints. Recheck a cached card without refreshing its signed lifetime.
			if err == nil && view != nil && time.Since(checked) >= time.Minute {
				checked = time.Now()
				err = e.apply(ctx, view)
			}
		case *controlv1.Envelope_MeshView:
			view, checked = body.MeshView, time.Now()
			err = e.apply(ctx, view)
		default:
			return errHandshake
		}
		if err != nil {
			return err
		}
	}
}

func (e *EdgeSession) replace(next map[string]*edgeDestination) {
	e.mu.Lock()
	old := e.targets
	e.targets = next
	e.mu.Unlock()
	for id, d := range old {
		if next[id] != d {
			d.timer.Stop()
			d.cancel()
		}
	}
}

func (e *EdgeSession) apply(ctx context.Context, v *controlv1.MeshView) error {
	if v == nil || len(v.Machines)+len(v.Groups)+len(v.Edges)+len(v.GroupPairs) != 0 {
		return errHandshake
	}
	now := time.Now()
	next := make(map[string]*edgeDestination)
	defer func() {
		for id, d := range next {
			if e.targets[id] != d {
				d.timer.Stop()
				d.cancel()
			}
		}
	}()
	ids := make(map[string]bool)
	for _, n := range v.Neighbors {
		dest, until, err := e.verify(n, now)
		if err != nil || !until.After(now) || !dest.valid() || dest.Machine != n.GetMachineId() || n.GetGrantId() == "" || !n.GetDial() || n.GetReciprocal() {
			continue
		}
		if next[dest.Machine] != nil || (e.kind == "gateway") != (len(n.Routes) > 0) {
			return errHandshake
		}
		var routes []edgeRoute
		for _, r := range n.Routes {
			if r.GetRouteId() == "" || ids[r.RouteId] || r.Service == "" || r.Port == 0 || r.Port > 65535 || r.Port == 22 {
				return errHandshake
			}
			ids[r.RouteId] = true
			routes = append(routes, edgeRoute{r.RouteId, r.Service, uint16(r.Port)})
		}
		d := e.targets[dest.Machine]
		if d == nil || d.ctx.Err() != nil || d.enrollment.Pin.ID != dest.Pin.ID || d.enrollment.IP != dest.IP || d.grant != n.GrantId || !slices.Equal(d.routes, routes) {
			d = &edgeDestination{enrollment: dest, grant: n.GrantId, routes: routes}
			d.ctx, d.cancel = context.WithCancel(ctx)
		} else {
			d.timer.Stop()
		}
		d.expires.Store(until.Unix())
		d.timer = time.AfterFunc(time.Until(until), func() {
			if time.Now().Unix() >= d.expires.Load() {
				d.cancel()
			}
		})
		next[dest.Machine] = d
	}
	e.replace(next)
	return nil
}

// DialGateway binds the trusted attachment to its original destination.
func (e *EdgeSession) DialGateway(ctx context.Context, route, machine, service string, port uint16) (net.Conn, error) {
	d := e.target(machine)
	if e.kind != "gateway" || d == nil || !slices.Contains(d.routes, edgeRoute{route, service, port}) {
		return nil, errHandshake
	}
	return e.dial(ctx, d, port)
}

func (e *EdgeSession) DialTerminal(ctx context.Context, machine, keyID string) (net.Conn, error) {
	d := e.target(machine)
	if e.kind != "web-terminal" || d == nil || d.enrollment.Pin.ID != keyID {
		return nil, errHandshake
	}
	return e.dial(ctx, d, clientstream.SSHPort)
}

func (e *EdgeSession) target(machine string) *edgeDestination {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.targets[machine]
}

func (e *EdgeSession) dial(ctx context.Context, d *edgeDestination, port uint16) (net.Conn, error) {
	d.mu.Lock()
	if ctx.Err() != nil || d.ctx.Err() != nil || time.Now().Unix() >= d.expires.Load() {
		d.mu.Unlock()
		return nil, errHandshake
	}
	if d.client != nil {
		select {
		case <-d.client.Done():
			d.client = nil
		default:
		}
	}
	if d.client == nil {
		ports := []uint16{clientstream.SSHPort}
		if e.kind == "gateway" {
			ports = nil
			for _, r := range d.routes {
				ports = append(ports, r.port)
			}
		}
		c, err := OpenEdgeClient(d.ctx, e.session, e.keys, e.kind, d.enrollment, d.grant, ports)
		if err != nil {
			d.mu.Unlock()
			return nil, err
		}
		d.client = c
	}
	client := d.client
	d.mu.Unlock()
	return client.DialContext(ctx, "tcp", netip.AddrPortFrom(d.enrollment.IP, port).String())
}
