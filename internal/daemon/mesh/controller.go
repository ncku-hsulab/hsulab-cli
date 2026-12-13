//go:build connect2

package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
)

type Directory interface {
	MeshSnapshot(*controlv1.MeshView, map[string]docs.Head) (docs.Snapshot, map[string]authz.Peer, error)
	MeshRevocations() map[string]bool
}

// Controller owns the active carrier and a single network stack. A new session
// has no peers until the revocation replay and signed view have both arrived.
type Controller struct {
	DNS        func(context.Context, string, func(string) netip.Addr) error
	SSH        *OwnerSSH
	Keys       *keys.MeshKeys
	Directory  Directory
	Local      func() string
	StateDir   string
	Direct     bool
	STUNServer string
	Device     func(context.Context, protocol.Binding, []protocol.Binding) (tun.Device, error)

	mu      sync.Mutex
	session transport.Session
	ctx     context.Context
	view    *controlv1.MeshView
	heads   map[string]docs.Head
	active  *generation
}

const maxDialHandshakes = 16

type generation struct {
	pairTimer  *time.Timer
	pairExpiry time.Time
	dns        atomic.Pointer[dnsTable]
	logins     atomic.Pointer[loginView]
	sessions   sync.WaitGroup
	handshakes chan struct{}
	ctx        context.Context
	stop       context.CancelFunc
	activity   *Activity
	stack      *Userspace
	peers      map[string]*controllerPeer
	target     atomic.Pointer[authz.Target]
	snapshot   docs.Snapshot
	facts      map[string]authz.Peer
	revoked    map[string]bool
}

func (c *Controller) shutdown() {
	g := c.active
	if g == nil {
		return
	}
	c.active = nil
	if g.pairTimer != nil {
		g.pairTimer.Stop()
	}
	g.stop()
	_ = g.stack.Close()
	g.sessions.Wait()
	for _, p := range g.peers {
		if p.timer != nil {
			p.timer.Stop()
		}
		p.wg.Wait()
	}
	_ = g.activity.Close()
}

func (c *Controller) StartSession(ctx context.Context, s transport.Session) func() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.shutdown()
	c.ctx, c.session, c.view = ctx, s, nil
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.session == s {
			c.shutdown()
			c.session = nil
			c.view = nil
		}
	}
}

func (c *Controller) ApplyMeshView(view *controlv1.MeshView) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil || view == nil {
		return errHandshake
	}
	c.view = view
	return c.refresh()
}

func (c *Controller) Recheck() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.view != nil {
		_ = c.refresh()
	}
}

func (c *Controller) refresh() (err error) {
	defer func() {
		if err != nil {
			c.shutdown()
		}
	}()
	file := filepath.Join(c.StateDir, "mesh-heads.json")
	if c.heads == nil && c.StateDir != "" {
		raw, e := os.ReadFile(file)
		if e == nil {
			var h map[string]docs.Head
			if json.Unmarshal(raw, &h) != nil || h == nil {
				return errHandshake
			}
			c.heads = h
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	id := c.Local()
	revoked := c.Directory.MeshRevocations()
	snap, facts, err := c.Directory.MeshSnapshot(withoutRevokedPeers(c.view, id, revoked), c.heads)
	if err != nil {
		return err
	}
	m, ok := snap.Machines[id]
	if !ok || revoked[m.Pin.ID] || c.ctx.Err() != nil {
		return errHandshake
	}
	var pairs policystore.MeshPairs
	if dir, ok := c.Directory.(pairDirectory); ok {
		pairs = dir.MeshGroupPairs(c.view, snap.Heads, time.Now())
	}
	if !maps.Equal(c.heads, snap.Heads) && c.StateDir != "" {
		raw, e := json.Marshal(snap.Heads)
		if e != nil {
			return e
		}
		if e = fsutil.WriteFileAtomic(file, raw, 0o600); e != nil {
			return e
		}
	}
	c.heads = snap.Heads
	local := Enrollment{id, m.Pin, m.Policy.Enrollment().Address}
	if g := c.active; g != nil && g.ctx.Err() == nil && g.stack.Binding().Node() == id && g.stack.Binding().Valid(time.Now()) &&
		g.snapshot.Machines[id].Policy.Enrollment() == m.Policy.Enrollment() && reflect.DeepEqual(g.facts[id], facts[id]) && reflect.DeepEqual(g.snapshot.Groups, snap.Groups) {
		c.reconcile(g, local, snap, facts, revoked, pairs)
		if c.SSH != nil {
			g.updateLogins(c.view, m)
		}
		return nil
	}
	c.shutdown()
	sk, signed, err := c.Keys.Binding(id, local.Pin.ID, local.IP, time.Now())
	if err != nil {
		return err
	}
	b, err := protocol.VerifyKey(signed, local.Pin, id, local.IP, time.Now())
	if err != nil {
		return err
	}
	g := &generation{peers: map[string]*controllerPeer{}, handshakes: make(chan struct{}, maxDialHandshakes)}
	target := meshTarget(m, snap.Groups, revoked)
	g.target.Store(&target)
	a, err := OpenActivity(c.StateDir, id, func() authz.Target { return *g.target.Load() })
	if err != nil {
		return err
	}
	var iface string
	var u *Userspace
	if c.Device == nil {
		u, err = OpenUserspacePool(b, sk, a)
	} else {
		var nic tun.Device
		nic, err = c.Device(c.ctx, b, nil)
		if err == nil && c.DNS != nil {
			iface, _ = nic.Name()
		}
		if err == nil && c.SSH != nil {
			wrapped, e := wrapSSHDevice(nic, b.Address())
			if e == nil {
				nic = wrapped
			}
		}
		if err == nil {
			var node *Node
			node, err = OpenPool(nic, b, sk, a)
			if err != nil {
				err = errors.Join(err, nic.Close())
			} else {
				u = &Userspace{node: node, local: b.Address(), done: node.Done()}
			}
		}
	}
	if err != nil {
		_ = a.Close()
		return err
	}
	g.ctx, g.stop = context.WithDeadline(c.ctx, b.Expires())
	g.activity, g.stack = a, u
	c.active = g
	c.reconcile(g, local, snap, facts, revoked, pairs)
	if c.SSH != nil {
		g.updateLogins(c.view, m)
		c.SSH.start(g)
	}
	if c.DNS != nil && iface != "" {
		g.sessions.Go(func() {
			if err := c.DNS(g.ctx, iface, g.lookupDNS); err != nil && g.ctx.Err() == nil {
				slog.Warn("Connect DNS unavailable, use hsulab connect dial", "error", err)
			}
		})
	}
	go c.watch(g)
	return nil
}

// Runtime.Dial calls ready synchronously before it waits for the link to
// close. Only the handshake occupies a slot, even on a long-lived link.
func (g *generation) dialPeer(ctx context.Context, dial func(ready func())) bool {
	select {
	case <-ctx.Done():
		return false
	case g.handshakes <- struct{}{}:
	}
	connected := false
	if ctx.Err() == nil {
		dial(func() {
			connected = true
			<-g.handshakes
		})
	}
	if !connected {
		<-g.handshakes
	}
	return connected
}

func (g *generation) redial(ctx context.Context, s transport.Session, r *Runtime) {
	delay := time.Second
	for ctx.Err() == nil && r.valid() {
		if g.dialPeer(ctx, func(ready func()) { _ = r.Dial(ctx, s, ready) }) {
			delay = time.Second
		}
		if ctx.Err() != nil {
			return
		}
		// Keep the first retry at least a second out and the maximum at 30s.
		jitter := time.Duration(rand.Int64N(int64(delay/2) + 1)) //nolint:gosec // retry timing only
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay + jitter):
		}
		delay = min(delay*2, 20*time.Second)
	}
}

func (c *Controller) watch(g *generation) {
	timer := time.NewTicker(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-g.ctx.Done():
			c.mu.Lock()
			if c.active == g {
				c.shutdown()
				if c.ctx.Err() == nil {
					_ = c.refresh()
				}
			}
			c.mu.Unlock()
			return
		case <-timer.C:
			_ = g.activity.Flush()
			c.mu.Lock()
			if c.active == g {
				_ = c.refresh()
			}
			c.mu.Unlock()
		}
	}
}

func (c *Controller) Handles(k controlv1.StreamHeader_Kind) bool {
	return k == controlv1.StreamHeader_KIND_MESH
}

func (c *Controller) ServeMesh(ctx context.Context, st transport.Stream, h *controlv1.StreamHeader, ready func()) error {
	c.mu.Lock()
	g := c.active
	var p *controllerPeer
	if g != nil {
		p = g.peers[h.GetRequester().GetDeviceKeyId()]
	}
	if p == nil || p.dial {
		c.mu.Unlock()
		_ = st.Close()
		return errHandshake
	}
	p.wg.Add(1)
	c.mu.Unlock()
	defer p.wg.Done()
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	return p.runtime.ServeMesh(life, st, h, ready)
}

// Persistent idle mesh links must not block unattended daemon updates.
func (c *Controller) ActiveStreams() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil {
		return 0
	}
	gate := c.active.stack.node.gate
	gate.mu.Lock()
	defer gate.mu.Unlock()
	now := time.Now()
	count := 0
	for k, state := range gate.flows.entries {
		if now.Before(state.until) && (k.proto == "UDP" || k.proto == "TCP" && state.established && (!state.localFIN || !state.remoteFIN)) {
			count++
		}
	}
	return count
}

func (c *Controller) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	stack, link, dst, err := c.dialTarget(network, address)
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(link, cancel)
	defer stop()
	if link.Err() != nil {
		return nil, net.ErrClosed
	}
	return stack.DialContext(life, network, dst)
}

// Resolve and authorize against one snapshot. A peer withdrawal cancels
// pending dials without holding the controller lock during network I/O.
func (c *Controller) dialTarget(network, address string) (*Userspace, context.Context, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	g := c.active
	if g == nil {
		return nil, nil, "", net.ErrClosed
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, nil, "", err
	}
	name := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(host), "."), ".hsulab.internal")
	now := time.Now()
	for _, link := range g.peers {
		if link.external == nil || (!link.dial && !link.external.reciprocal) || !link.runtime.valid() {
			continue
		}
		b := link.external.card.Enrollment
		if b.Name != name && b.Address.String() != host {
			continue
		}
		dst, e := netip.ParseAddrPort(net.JoinHostPort(b.Address.String(), port))
		if e != nil || dst.Port() == 0 || dst.Port() == 22 {
			return nil, nil, "", errHandshake
		}
		return g.stack, link.ctx, dst.String(), nil
	}
	id := g.stack.Binding().Node()
	for other, member := range g.snapshot.Machines {
		b := member.Policy.Enrollment()
		if other == id || (b.Name != name && b.Address.String() != host) {
			continue
		}
		link := g.peers[member.Pin.ID]
		if link == nil || !link.runtime.valid() {
			return nil, nil, "", errHandshake
		}
		target := meshTarget(member, link.groups, g.revoked)
		dst, err := netip.ParseAddrPort(net.JoinHostPort(b.Address.String(), port))
		if err != nil || dst.Port() == 0 {
			return nil, nil, "", errHandshake
		}
		peer := g.facts[id]
		peer.Binding = g.stack.Binding()
		packet := authz.Packet{Source: peer.Binding.Address(), Key: peer.Binding.PublicKey(), Protocol: strings.ToUpper(network), Port: dst.Port()}
		if dst.Port() == 22 && packet.Protocol == "TCP" && len(ownerAccounts(member, target, peer, now)) == 0 {
			return nil, nil, "", errHandshake
		}
		if !target.Authorize(peer, packet, now) {
			return nil, nil, "", errHandshake
		}
		return g.stack, link.ctx, dst.String(), nil
	}
	return nil, nil, "", errHandshake
}

func (c *Controller) HandleControl(env *controlv1.Envelope) error {
	if v := env.GetMeshView(); v != nil {
		return c.ApplyMeshView(v)
	}
	return nil
}
