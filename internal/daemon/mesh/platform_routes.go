//go:build connect2 && (darwin || linux || windows)

package mesh

import (
	"errors"
	"net/netip"
	"time"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// Callers hold the owning TUN's mutex. If the OS refused a removal, the peer
// is already disconnected. Retry that exact cleanup on the next attachment
// without replacing live routes or affecting traffic for any other peer.
type platformRoutes map[netip.Addr]platformRoute

type platformRoute struct {
	binding        protocol.Binding
	pendingRemoval bool
}

func (routes platformRoutes) prepare(local, peer protocol.Binding, remove func(netip.Addr) error) error {
	now := time.Now()
	ip := peer.Address()
	if !local.Valid(now) || !peer.Valid(now) || ip.BitLen() != local.Address().BitLen() || ip == local.Address() || peer.Node() == local.Node() {
		return errors.New("invalid mesh route binding")
	}
	if old, ok := routes[ip]; ok {
		if !old.pendingRemoval {
			return errors.New("peer route already installed")
		}
		return routes.release(old.binding, remove)
	}
	return nil
}

func (routes platformRoutes) release(peer protocol.Binding, remove func(netip.Addr) error) error {
	ip := peer.Address()
	old, ok := routes[ip]
	if !ok || old.binding != peer {
		return nil
	}
	if err := remove(ip); err != nil {
		old.pendingRemoval = true
		routes[ip] = old
		return err
	}
	delete(routes, ip)
	return nil
}
