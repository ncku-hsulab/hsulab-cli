//go:build connect2

package mesh

import (
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// PeerStream is a stream authenticated for one independently verified peer.
type PeerStream struct {
	Peer   authz.Peer
	Stream Stream
	Direct *Direct
}
type remote struct {
	peer      authz.Peer
	link      *link
	revoked   atomic.Bool
	removed   chan struct{}
	routes    peerRouter
	removeErr error
}

// Node owns its TUN, WireGuard device and streams. Changes are serialized by
// mu. The packet filter only takes gate.mu, never waiting for stream teardown.
type Node struct {
	mtuDevice meshMTUDevice
	mtu       int
	wg        *device.Device
	gate      *filteredTUN
	bind      *relayBind
	mu        sync.Mutex
	done      chan struct{}
	peers     map[netip.Addr]*remote
}

// Start starts a relay-backed device. The target callback supplies an immutable
// authorization snapshot on every packet, so grant reductions are immediate.
func Start(nic tun.Device, private *ecdh.PrivateKey, binding protocol.Binding, links []PeerStream, target func() authz.Target) (*Node, error) {
	return start(nic, private, binding, links, target, nil)
}

func start(nic tun.Device, private *ecdh.PrivateKey, binding protocol.Binding, links []PeerStream, target func() authz.Target, activity *Activity) (*Node, error) {
	if len(links) == 0 {
		return nil, errors.New("missing mesh peer")
	}
	return newNode(nic, private, binding, links, target, activity)
}

// OpenPool starts an empty node. The caller owns the shared activity store
// and must close it only after every attached peer has stopped.
func OpenPool(nic tun.Device, local protocol.Binding, sk *ecdh.PrivateKey, a *Activity) (*Node, error) {
	if a == nil {
		return nil, errors.New("missing mesh policy")
	}
	return newNode(nic, sk, local, nil, a.Target, a)
}

func newNode(nic tun.Device, private *ecdh.PrivateKey, binding protocol.Binding, links []PeerStream, target func() authz.Target, activity *Activity) (*Node, error) {
	local := binding.Address()
	if nic == nil || private == nil || private.Curve() != ecdh.X25519() || !binding.Matches(local, [32]byte(private.PublicKey().Bytes()), time.Now()) || target == nil || target().Machine() != binding.Node() {
		return nil, errors.New("invalid mesh configuration")
	}
	b := &relayBind{links: make(map[netip.AddrPort]*link), incoming: make(chan *incomingPacket, 16), done: make(chan struct{})}
	peers := make(map[netip.Addr]*remote)
	gate := &filteredTUN{activity: activity, Device: nic, local: binding, peers: peers, policy: target, used: make(map[string]time.Time)}
	wg := device.NewDevice(gate, b, device.NewLogger(device.LogLevelSilent, ""))
	n := &Node{wg: wg, peers: peers, gate: gate, bind: b, done: make(chan struct{})}
	sk := device.NoisePrivateKey(private.Bytes())
	sk[0] &= 248
	sk[31] = (sk[31] & 127) | 64
	err := wg.SetPrivateKey(sk)
	clear(sk[:])
	if err != nil {
		n.Close()
		return nil, err
	}
	for _, entry := range links {
		if _, err = n.install(entry); err != nil {
			n.Close()
			return nil, err
		}
	}
	if err = wg.Up(); err != nil {
		n.Close()
		return nil, err
	}
	if mux, ok := nic.(*sshMux); ok {
		nic = mux.Device
	}
	if mt, ok := nic.(meshMTUDevice); ok {
		n.mtuDevice, n.mtu = mt, 1280
		go n.watchMTU()
	}
	return n, nil
}

func (n *Node) Binding() protocol.Binding { return n.gate.local }
func (n *Node) Done() <-chan struct{}     { return n.done }

// install is called during construction or with n.mu held. The address,
// machine and key must each identify exactly one active peer.
func (n *Node) install(entry PeerStream) (*remote, error) {
	local := n.Binding()
	p := entry.Peer
	addr, key := p.Binding.Address(), p.Binding.PublicKey()
	now := time.Now()
	if entry.Stream == nil || p.Revoked || !local.Valid(now) || !p.Binding.Valid(now) || p.Binding.Node() == local.Node() || addr == local.Address() || addr.BitLen() != local.Address().BitLen() || key == local.PublicKey() || n.peers[addr] != nil {
		return nil, errors.New("invalid mesh peer")
	}
	for _, other := range n.peers {
		if other.peer.Binding.Node() == p.Binding.Node() || other.peer.Binding.PublicKey() == key {
			return nil, errors.New("duplicate mesh peer")
		}
	}
	p.Roles = slices.Clone(p.Roles)
	l := &link{stream: entry.Stream, endpoint: netip.AddrPortFrom(addr, 1), done: make(chan struct{})}
	l.traffic.previous.at = now
	if entry.Direct != nil {
		if !entry.Direct.valid(local, p.Binding) {
			return nil, errors.New("invalid mesh direct path")
		}
		l.direct = *entry.Direct
	}
	r := &remote{peer: p, link: l, removed: make(chan struct{})}
	if !n.bind.add(l) {
		return nil, net.ErrClosed
	}
	cfg := fmt.Sprintf("public_key=%x\nendpoint=%s\nallowed_ip=%s\n", key, l.endpoint, netip.PrefixFrom(addr, addr.BitLen()))
	if err := n.wg.IpcSet(cfg); err != nil {
		n.bind.remove(l)
		n.wg.RemovePeer(key)
		return nil, errors.New("mesh peer setup failed")
	}
	n.gate.mu.Lock()
	n.peers[addr] = r
	n.gate.mu.Unlock()
	n.bind.listen(r.link)
	return r, nil
}

// A system TUN can manage exact host routes for dynamically attached peers.
// Closing the TUN must also release any routes still present on shutdown.
type peerRouter interface {
	AddPeer(protocol.Binding) error
	RemovePeer(protocol.Binding) error
}

// Attach returns a lease on this stream only. A stale caller cannot close a
// replacement connection to the same machine. The caller closes the stream
// and direct socket on error, including failure to install a host route.
func (n *Node) Attach(entry PeerStream) (Pair, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	select {
	case <-n.done:
		return nil, net.ErrClosed
	default:
	}
	if err := n.applyMTU(1280); err != nil {
		return nil, err
	}
	r, err := n.install(entry)
	if err != nil {
		return nil, err
	}
	if routes, ok := n.gate.Device.(peerRouter); ok {
		if err := routes.AddPeer(r.peer.Binding); err != nil {
			n.remove(r.peer.Binding.Address(), r)
			return nil, err
		}
		r.routes = routes
	}
	p := &attachment{node: n, remote: r}
	go p.watch()
	return p, nil
}

type attachment struct {
	node   *Node
	remote *remote
}

func (p *attachment) Done() <-chan struct{} { return p.remote.removed }
func (p *attachment) Close() error {
	n := p.node
	n.mu.Lock()
	defer n.mu.Unlock()
	if ip := p.remote.peer.Binding.Address(); n.peers[ip] == p.remote {
		n.remove(ip, p.remote)
	}
	return p.remote.removeErr
}

func (p *attachment) watch() {
	until := p.remote.peer.Binding.Expires()
	if local := p.node.Binding().Expires(); local.Before(until) {
		until = local
	}
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-p.remote.link.done:
	}
	_ = p.Close()
}

// Revoke closes both directions and removes the WireGuard peer.
func (n *Node) Revoke(ip netip.Addr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if r := n.peers[ip]; r != nil {
		n.remove(ip, r)
	}
}

func (n *Node) remove(ip netip.Addr, r *remote) {
	r.revoked.Store(true)
	n.gate.mu.Lock()
	delete(n.peers, ip)
	n.gate.mu.Unlock()
	n.gate.revokeFlows(ip)
	n.bind.remove(r.link)
	r.link.close()
	n.wg.RemovePeer(r.peer.Binding.PublicKey())
	if r.routes != nil {
		r.removeErr = r.routes.RemovePeer(r.peer.Binding)
	}
	close(r.removed)
}

// Close releases all streams before waiting on WireGuard's packet workers.
func (n *Node) Close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	select {
	case <-n.done:
		return
	default:
	}
	for _, r := range n.peers {
		r.revoked.Store(true)
		r.link.close()
	}
	n.wg.Close()
	for _, r := range n.peers {
		close(r.removed)
	}
	n.gate.mu.Lock()
	clear(n.peers)
	n.gate.mu.Unlock()
	close(n.done)
}

// Stream is the portion of transport.Stream needed by the relay bind.
type Stream interface {
	io.ReadWriteCloser
	SetDeadline(time.Time) error
}
