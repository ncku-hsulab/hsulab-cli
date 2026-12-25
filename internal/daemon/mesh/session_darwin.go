//go:build connect2 && darwin

package mesh

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// MacPair owns a single point-to-point interface. The kernel owns the peer
// host route for precisely the lifetime of the utun descriptor. Never reuse
// another VPN's interface, edit the default route or persist network settings.
type MacPair struct {
	name   string
	node   *Node
	once   sync.Once
	done   chan struct{}
	cancel context.CancelFunc
	err    error
}

func routeFor(ctx context.Context, ip netip.Addr) (dst, iface string, err error) {
	r, err := inspectMacRoute(ctx, macCommand, ip)
	return r.dst, r.iface, err
}

type macRunner func(context.Context, string, ...string) ([]byte, error)

func macCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	// Only literal system tools, parsed IP addresses and kernel-selected utun names.
	var cmd *exec.Cmd
	switch path {
	case "/sbin/route":
		cmd = exec.CommandContext(ctx, "/sbin/route", args...) //nolint:gosec // exact host route arguments assembled locally
	case "/sbin/ifconfig":
		cmd = exec.CommandContext(ctx, "/sbin/ifconfig", args...) //nolint:gosec // literal tool and validated local utun parameters
	default:
		return nil, errors.New("unknown macOS route command")
	}
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	return cmd.CombinedOutput()
}

func macFamily(ip netip.Addr) string {
	if ip.Is6() {
		return "-inet6"
	}
	return "-inet"
}

// macRoute is the entry the kernel uses for one address. A cloned entry is the kernel's own cache of a wider route,
// kept for as long as some program talks to the address.
type macRoute struct {
	dst, iface     string
	cloned, scoped bool
}

// settledMacRoute returns the configured route for ip. While a peer is away, programs that keep trying to reach it (an
// SMB mount, a browser) make the kernel clone the default route for its address, and never let that entry expire. It
// hides what is configured and nobody owns it, so it is dropped before looking; the kernel makes it again when needed.
func settledMacRoute(ctx context.Context, run macRunner, ip netip.Addr) (macRoute, error) {
	for range 5 {
		r, err := inspectMacRoute(ctx, run, ip)
		if err != nil || !r.cloned || r.dst != ip.String() {
			return r, err
		}
		args := []string{"-n", "delete", macFamily(ip), "-host", ip.String()}
		if r.scoped {
			args = append(args, "-ifscope", r.iface)
		}
		// It may expire by itself in between.
		if out, err := run(ctx, "/sbin/route", args...); err != nil && !strings.Contains(string(out), "not in table") {
			return macRoute{}, fmt.Errorf("drop cached route: %w", err)
		}
	}
	return macRoute{}, fmt.Errorf("cached route for %s keeps coming back", ip)
}

func inspectMacRoute(ctx context.Context, run macRunner, ip netip.Addr) (r macRoute, err error) {
	out, err := run(ctx, "/sbin/route", "-n", "get", macFamily(ip), ip.String())
	if err != nil {
		// A machine without an IPv6 uplink need not have a default route.
		if ctx.Err() == nil && strings.Contains(string(out), "not in table") {
			return macRoute{dst: "unreachable"}, nil
		}
		return macRoute{}, fmt.Errorf("inspect host route: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch k {
		case "destination":
			r.dst = strings.TrimSpace(v)
		case "interface":
			r.iface = strings.TrimSpace(v)
		case "flags":
			flags := strings.Split(strings.Trim(strings.TrimSpace(v), "<>"), ",")
			r.cloned, r.scoped = slices.Contains(flags, "WASCLONED"), slices.Contains(flags, "IFSCOPE")
		}
	}
	if r.dst == "" || r.iface == "" {
		return macRoute{}, errors.New("incomplete host route")
	}
	return r, nil
}

// StartMacPair consumes the authenticated stream. Failure closes all owned
// resources. Both the caller context and peer key expiry end the session.
func StartMacPair(ctx context.Context, sk *ecdh.PrivateKey, local protocol.Binding, remote PeerStream, target func() authz.Target) (*MacPair, error) {
	return startMacPair(ctx, sk, local, remote, target, nil)
}

// OpenMacDevice supplies Runtime.Open with an ephemeral point-to-point utun.
func OpenMacDevice(ctx context.Context, local protocol.Binding, remote PeerStream, sk *ecdh.PrivateKey, a *Activity) (Pair, error) {
	return startMacPair(ctx, sk, local, remote, a.Target, a)
}

func startMacPair(ctx context.Context, sk *ecdh.PrivateKey, local protocol.Binding, remote PeerStream, target func() authz.Target, activity *Activity) (pair *MacPair, err error) {
	if remote.Stream == nil {
		return nil, errors.New("missing stream")
	}
	defer func() {
		if pair == nil {
			_ = remote.Stream.Close()
			if remote.Direct != nil && remote.Direct.Conn != nil {
				_ = remote.Direct.Conn.Close()
			}
		}
	}()
	addr, peer := local.Address(), remote.Peer.Binding.Address()
	if !addr.Is4() || !peer.Is4() || addr == peer || !local.Valid(time.Now()) || !remote.Peer.Binding.Valid(time.Now()) || os.Getenv("WG_TUN_NAME_FILE") != "" {
		return nil, errors.New("invalid point-to-point configuration")
	}
	setup, cancelSetup := context.WithTimeout(ctx, 5*time.Second)
	defer cancelSetup()
	for _, ip := range []netip.Addr{addr, peer} {
		dst, _, e := routeFor(setup, ip)
		if e != nil {
			return nil, e
		}
		if dst != "default" {
			return nil, fmt.Errorf("existing route for %s, refusing to replace it", ip)
		}
	}
	nic, e := tun.CreateTUN("utun", 1280)
	if e != nil {
		return nil, fmt.Errorf("create temporary utun: %w", e)
	}
	defer func() {
		if pair == nil {
			_ = nic.Close()
		}
	}()
	name, e := nic.Name()
	if e != nil {
		return nil, e
	}
	// A /32 point-to-point address creates only the host route. No route add,
	// route delete, networksetup, scutil, resolver file or hosts block.
	if _, e = macCommand(setup, "/sbin/ifconfig", name, "inet", addr.String(), peer.String(), "netmask", "255.255.255.255", "up"); e != nil {
		return nil, fmt.Errorf("configure temporary utun: %w", e)
	}
	dst, iface, e := routeFor(setup, peer)
	if e != nil || iface != name || dst != peer.String() {
		return nil, errors.New("peer host route did not attach to the new interface")
	}
	node, e := start(nic, sk, local, []PeerStream{remote}, target, activity)
	if e != nil {
		return nil, e
	}
	deadline := local.Expires()
	if remote.Peer.Binding.Expires().Before(deadline) {
		deadline = remote.Peer.Binding.Expires()
	}
	lifetime, cancel := context.WithDeadline(ctx, deadline)
	p := &MacPair{name: name, node: node, done: make(chan struct{}), cancel: cancel}
	peerDone := node.peers[peer].link.done
	go func() {
		select {
		case <-lifetime.Done():
		case <-peerDone:
		}
		_ = p.Close()
	}()
	return p, nil
}

// Done closes when the session has finished its teardown.
func (p *MacPair) Done() <-chan struct{} { return p.done }

// Close is a synchronous barrier for restart, uninstall and replacement.
func (p *MacPair) Close() error {
	p.once.Do(func() {
		defer close(p.done)
		p.cancel()
		p.node.Close()
		p.err = waitMacDetach(p.name)
	})
	return p.err
}

func waitMacDetach(name string) error {
	until := time.Now().Add(2 * time.Second)
	for {
		interfaces, err := net.Interfaces()
		if err != nil {
			return err
		}
		found := false
		for _, iface := range interfaces {
			if iface.Name == name {
				found = true
				break
			}
		}
		if !found {
			return nil
		}
		if time.Now().After(until) {
			return fmt.Errorf("interface %s has not detached", name)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
