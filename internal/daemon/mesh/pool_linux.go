//go:build connect2 && linux

package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

const linuxTunnelName = "hsulab0"

type linuxRunner func(context.Context, ...string) ([]byte, error)

type linuxTUN struct {
	tun.Device
	local    protocol.Binding
	run      linuxRunner
	mu       sync.Mutex
	peers    platformRoutes
	closed   bool
	closeErr error
}

func linuxFamily(ip netip.Addr) string {
	if ip.Is6() {
		return "-6"
	}
	return "-4"
}

func linuxHost(ip netip.Addr) string { return netip.PrefixFrom(ip, ip.BitLen()).String() }

type linuxRoute struct {
	Destination string `json:"dst"`
	Device      string `json:"dev"`
}

func linuxRoutes(ctx context.Context, run linuxRunner, ip netip.Addr, args ...string) ([]linuxRoute, error) {
	out, err := run(ctx, append([]string{"-j", linuxFamily(ip), "route"}, args...)...)
	if err != nil {
		return nil, err
	}
	var rows []linuxRoute
	if json.Unmarshal(out, &rows) != nil || rows == nil {
		return nil, errors.New("invalid iproute2 route response")
	}
	return rows, nil
}

// iproute2's match selects covering routes, including routes in VPN tables.
// The default route alone is harmless. Do not override a more specific one.
func linuxRouteAvailable(ctx context.Context, run linuxRunner, ip netip.Addr) error {
	rows, err := linuxRoutes(ctx, run, ip, "show", "table", "all", "match", linuxHost(ip))
	if err != nil {
		return err
	}
	for _, row := range rows {
		switch row.Destination {
		case "default", "0.0.0.0/0", "::/0":
		default:
			return fmt.Errorf("existing route covers %s, refusing to replace it", ip)
		}
	}
	return nil
}

func (d *linuxTUN) setup(ctx context.Context, peers []protocol.Binding) error {
	ip := d.local.Address()
	if _, err := d.run(ctx, linuxFamily(ip), "address", "add", linuxHost(ip), "dev", linuxTunnelName, "noprefixroute"); err != nil {
		return err
	}
	if _, err := d.run(ctx, "link", "set", "dev", linuxTunnelName, "up"); err != nil {
		return err
	}
	for _, p := range peers {
		if err := d.add(ctx, p); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (d *linuxTUN) AddPeer(p protocol.Binding) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return d.add(ctx, p)
}

// Keep the exclusive hsulab0 descriptor open until iproute2 returns.
func (d *linuxTUN) setMeshMTU(mtu int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.Device == nil {
		return net.ErrClosed
	}
	if mtu != 1280 && mtu != 1420 {
		return errors.New("invalid Linux mesh MTU request")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := d.run(ctx, "link", "set", "dev", linuxTunnelName, "mtu", strconv.Itoa(mtu)); err != nil {
		return fmt.Errorf("set Linux mesh MTU: %w", err)
	}
	return ctx.Err()
}

func (d *linuxTUN) add(ctx context.Context, p protocol.Binding) error {
	if d.closed {
		return net.ErrClosed
	}
	if err := d.peers.prepare(d.local, p, d.deleteRoute); err != nil {
		return err
	}
	ip := p.Address()
	if err := linuxRouteAvailable(ctx, d.run, ip); err != nil {
		return err
	}
	if _, err := d.run(ctx, linuxFamily(ip), "route", "add", linuxHost(ip), "dev", linuxTunnelName, "proto", "static", "src", d.local.Address().String()); err != nil {
		return err
	}
	d.peers[ip] = platformRoute{binding: p}
	rows, err := linuxRoutes(ctx, d.run, ip, "get", ip.String(), "from", d.local.Address().String())
	if err != nil || len(rows) != 1 || rows[0].Device != linuxTunnelName {
		return errors.Join(errors.New("mesh route verification failed on Linux"), err, d.remove(p))
	}
	return nil
}

func (d *linuxTUN) RemovePeer(p protocol.Binding) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.remove(p)
}

func (d *linuxTUN) remove(p protocol.Binding) error {
	return d.peers.release(p, d.deleteRoute)
}

func (d *linuxTUN) deleteRoute(ip netip.Addr) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Check the exact prefix and scope deletion to our interface. If a VPN
	// replaced the route, its entry must survive this peer's departure.
	rows, err := linuxRoutes(ctx, d.run, ip, "show", "table", "main", "exact", linuxHost(ip), "proto", "static")
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.Device == linuxTunnelName && (row.Destination == ip.String() || row.Destination == linuxHost(ip)) {
			if _, err = d.run(ctx, linuxFamily(ip), "route", "del", linuxHost(ip), "dev", linuxTunnelName, "proto", "static", "src", d.local.Address().String()); err != nil {
				return err
			}
			break
		}
	}
	return nil
}

// Closing the exclusive descriptor destroys the interface and all routes
// attached to its index, including on abnormal daemon termination.
func (d *linuxTUN) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.closed = true
		d.closeErr = d.Device.Close()
		clear(d.peers)
	}
	return d.closeErr
}
