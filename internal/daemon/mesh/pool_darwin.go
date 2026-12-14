//go:build connect2 && darwin

package mesh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// macTUN owns only the freshly allocated utun. An exact host route is added
// for each live peer. The kernel detaches its routes when the descriptor closes.
type macTUN struct {
	tun.Device
	name     string
	local    protocol.Binding
	run      macRunner
	mu       sync.Mutex
	peers    platformRoutes
	closed   bool
	closeErr error
}

// CreateMacTUN prepares a temporary interface. Pass no peers for OpenPool.
// Never adopt an existing interface, change a default route or persist settings.
func CreateMacTUN(ctx context.Context, local protocol.Binding, peers []protocol.Binding) (tun.Device, error) {
	if !local.Valid(time.Now()) || os.Getenv("WG_TUN_NAME_FILE") != "" {
		return nil, errors.New("invalid macOS mesh configuration")
	}
	setup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := macRouteAvailable(setup, macCommand, local.Address()); err != nil {
		return nil, err
	}
	nic, err := tun.CreateTUN("utun", 1280)
	if err != nil {
		return nil, fmt.Errorf("create macOS mesh interface: %w", err)
	}
	name, err := nic.Name()
	if err != nil || !strings.HasPrefix(name, "utun") {
		return nil, errors.Join(errors.New("invalid utun name"), err, nic.Close())
	}
	m := &macTUN{Device: nic, name: name, local: local, run: macCommand, peers: make(platformRoutes)}
	if err = m.setup(setup, peers); err != nil {
		return nil, errors.Join(err, m.Close())
	}
	return m, nil
}

// A utun whose address points at itself hands the daemon every packet this Mac sends to its own
// Mesh address, and no peer owns that address. Give those packets back to the kernel as input, which
// is what Linux and Windows do without asking, so the machine can ping and reach itself by its own
// address and name. They never enter WireGuard or the peer filter.
func (m *macTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	local := m.local.Address()
	for {
		n, err := m.Device.Read(bufs, sizes, offset)
		if err != nil {
			return n, err
		}
		kept := 0
		for i := 0; i < n && i < len(bufs) && i < len(sizes); i++ {
			buf, size := bufs[i], sizes[i]
			if offset < 0 || size < 0 || offset+size > len(buf) {
				continue
			}
			if selfAddressed(buf[offset:offset+size], local) {
				_, _ = m.Write([][]byte{buf[:offset+size]}, offset)
				continue
			}
			if kept != i {
				copy(bufs[kept][offset:], buf[offset:offset+size])
				sizes[kept] = size
			}
			kept++
		}
		if kept > 0 {
			return kept, nil
		}
	}
}

func macRouteAvailable(ctx context.Context, run macRunner, addr netip.Addr) error {
	dst, _, err := inspectMacRoute(ctx, run, addr)
	if err != nil {
		return err
	}
	if dst != "default" && dst != "unreachable" {
		return fmt.Errorf("existing route for %s, refusing to replace it", addr)
	}
	return nil
}

func (m *macTUN) setup(ctx context.Context, peers []protocol.Binding) error {
	ip := m.local.Address()
	// Point the local end at itself. Peer addresses are separate host routes.
	args := []string{m.name, "inet", ip.String(), ip.String(), "netmask", "255.255.255.255", "up"}
	if ip.Is6() {
		args = []string{m.name, "inet6", ip.String(), "prefixlen", "128", "up"}
	}
	if _, err := m.run(ctx, "/sbin/ifconfig", args...); err != nil {
		return fmt.Errorf("configure macOS mesh interface: %w", err)
	}
	for _, p := range peers {
		if err := m.add(ctx, p); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (m *macTUN) AddPeer(p protocol.Binding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return m.add(ctx, p)
}

// Use the kernel-assigned name captured at creation. Holding mu prevents
// Close from releasing the utun for reuse while ifconfig is running.
func (m *macTUN) setMeshMTU(mtu int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.Device == nil {
		return net.ErrClosed
	}
	if (mtu != 1280 && mtu != 1420) || !strings.HasPrefix(m.name, "utun") {
		return errors.New("invalid macOS mesh MTU request")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := m.run(ctx, "/sbin/ifconfig", m.name, "mtu", strconv.Itoa(mtu)); err != nil {
		return fmt.Errorf("set macOS mesh MTU: %w", err)
	}
	return ctx.Err()
}

func (m *macTUN) add(ctx context.Context, p protocol.Binding) error {
	if m.closed {
		return net.ErrClosed
	}
	if err := m.peers.prepare(m.local, p, m.deleteRoute); err != nil {
		return err
	}
	ip := p.Address()
	if err := macRouteAvailable(ctx, m.run, ip); err != nil {
		return err
	}
	if _, err := m.run(ctx, "/sbin/route", "-n", "add", macFamily(ip), "-host", ip.String(), "-interface", m.name); err != nil {
		return fmt.Errorf("install mesh host route: %w", err)
	}
	m.peers[ip] = platformRoute{binding: p}
	dst, iface, err := inspectMacRoute(ctx, m.run, ip)
	if err != nil || dst != ip.String() || iface != m.name {
		return errors.Join(errors.New("mesh route verification failed"), err, m.remove(p))
	}
	return nil
}

func (m *macTUN) RemovePeer(p protocol.Binding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.remove(p)
}

func (m *macTUN) remove(p protocol.Binding) error {
	return m.peers.release(p, m.deleteRoute)
}

func (m *macTUN) deleteRoute(ip netip.Addr) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	dst, iface, err := inspectMacRoute(ctx, m.run, ip)
	if err != nil {
		return err
	}
	// Never delete a route already replaced by another VPN or administrator.
	if dst == ip.String() && iface == m.name {
		if _, err = m.run(ctx, "/sbin/route", "-n", "delete", macFamily(ip), "-host", ip.String(), "-interface", m.name); err != nil {
			return fmt.Errorf("remove mesh host route: %w", err)
		}
	}
	return nil
}

func (m *macTUN) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		m.closeErr = errors.Join(m.Device.Close(), waitMacDetach(m.name))
		clear(m.peers)
	}
	return m.closeErr
}
