//go:build connect2

package mesh

import (
	"context"
	"crypto/ecdh"
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// Userspace is an isolated stack with no system routes, resolver, or
// fallback dialer. An application can only dial an attached authenticated peer.
type Userspace struct {
	node        *Node
	done        <-chan struct{}
	stack       *netstack.Net
	local, peer netip.Addr
}

// The netstack TUN is not idempotent on Close. Both a failed WireGuard setup
// and its caller may release it.
type singleCloseTUN struct {
	tun.Device
	once sync.Once
	err  error
}

func (n *singleCloseTUN) Close() error {
	n.once.Do(func() { n.err = n.Device.Close() })
	return n.err
}

func OpenUserspace(local protocol.Binding, remote PeerStream, sk *ecdh.PrivateKey, a *Activity) (*Userspace, error) {
	return openUserspace(local, sk, a, []PeerStream{remote})
}

// OpenUserspacePool creates one network stack shared across connections. Its
// listeners and unaffected TCP sessions survive losing an individual peer.
func OpenUserspacePool(local protocol.Binding, sk *ecdh.PrivateKey, a *Activity) (*Userspace, error) {
	return openUserspace(local, sk, a, nil)
}

func openUserspace(local protocol.Binding, sk *ecdh.PrivateKey, a *Activity, initial []PeerStream) (*Userspace, error) {
	if a == nil || !local.Address().IsValid() {
		return nil, errors.New("missing mesh policy")
	}
	nic, stack, err := netstack.CreateNetTUN([]netip.Addr{local.Address()}, nil, 1280)
	if err != nil {
		return nil, err
	}
	guard := &singleCloseTUN{Device: nic}
	node, err := newNode(guard, sk, local, initial, a.Target, a)
	if err != nil {
		_ = guard.Close()
		return nil, err
	}
	u := &Userspace{node: node, stack: stack, local: local.Address(), done: node.Done()}
	if len(initial) > 0 {
		u.peer = initial[0].Peer.Binding.Address()
		u.done = node.peers[u.peer].link.done
	}
	return u, nil
}

func (u *Userspace) Binding() protocol.Binding { return u.node.Binding() }
func (u *Userspace) Done() <-chan struct{}     { return u.done }
func (u *Userspace) Close() error              { u.node.Close(); return nil }

func (u *Userspace) Attach(remote PeerStream) (Pair, error) {
	if u.peer.IsValid() {
		return nil, errors.New("point-to-point mesh stack")
	}
	return u.node.Attach(remote)
}

func (u *Userspace) connected(ip netip.Addr) bool {
	u.node.gate.mu.Lock()
	r := u.node.peers[ip]
	u.node.gate.mu.Unlock()
	if r == nil || r.revoked.Load() {
		return false
	}
	select {
	case <-r.link.done:
		return false
	default:
		return true
	}
}

func (u *Userspace) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dst, err := netip.ParseAddrPort(address)
	if err != nil || !u.connected(dst.Addr()) || dst.Port() == 0 || (network != "tcp" && network != "udp") {
		return nil, errors.New("invalid mesh destination")
	}
	select {
	case <-u.Done():
		return nil, net.ErrClosed
	default:
	}
	if u.stack == nil {
		// Bind the source so an interface disappearing cannot select a LAN identity.
		d := net.Dialer{}
		local := netip.AddrPortFrom(u.local, 0)
		if network == "tcp" {
			d.LocalAddr = net.TCPAddrFromAddrPort(local)
		} else {
			d.LocalAddr = net.UDPAddrFromAddrPort(local)
		}
		return d.DialContext(ctx, network, dst.String())
	}
	return u.stack.DialContext(ctx, network, dst.String())
}

func (u *Userspace) ListenTCP(port uint16) (net.Listener, error) {
	if u.stack == nil || port == 0 || port == 22 {
		return nil, errors.New("reserved mesh port")
	}
	select {
	case <-u.Done():
		return nil, net.ErrClosed
	default:
	}
	return u.stack.ListenTCPAddrPort(netip.AddrPortFrom(u.local, port))
}
