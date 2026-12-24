//go:build connect2 && linux

package mesh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

const (
	meshZone           = "hsulab.internal"
	systemBusSocket    = "/run/dbus/system_bus_socket"
	resolvedName       = "org.freedesktop.resolve1"
	resolvedManager    = resolvedName + ".Manager"
	resolvedDelegate   = resolvedName + ".DnsDelegate"
	resolvedLink       = resolvedName + ".Link"
	resolvedPath       = dbus.ObjectPath("/org/freedesktop/resolve1")
	resolvedDNSScope   = 1 // SD_RESOLVED_DNS in a link's ScopesMask
	resolvedSetupLimit = 5 * time.Second
	// The controller waits for this cleanup during shutdown, so a stuck bus must not hold it for long.
	resolvedRevertLimit = time.Second
)

// linuxDNSAddress is a loopback address of its own, outside the pool of the local forwards (127.77.0.0/16). It is
// also added to hsulab0: systemd-resolved before 250 forces its queries out of the link they belong to, where
// the kernel finds 127.0.0.1 only on lo. Peers cannot reach it: filteredTUN admits only the Connect address.
var linuxDNSAddress = netip.MustParseAddr("127.78.0.53")

var errResolvedVersion = errors.New("systemd-resolved is too old: a DNS server with its own port needs systemd 246 or later")

// Argument and property shapes of org.freedesktop.resolve1.
type (
	resolvedServer struct {
		Family  int32
		Address []byte
		Port    uint16
		Name    string
	}
	resolvedDomain struct {
		Domain    string
		RouteOnly bool
	}
	resolvedLinkDomain struct {
		Index     int32
		Domain    string
		RouteOnly bool
	}
	resolvedDelegateRow struct {
		ID   string
		Path dbus.ObjectPath
	}
)

// resolvedBus calls one checked systemd-resolved instance.
type resolvedBus interface {
	Call(ctx context.Context, path dbus.ObjectPath, method string, args ...any) ([]any, error)
	Close() error
}

type linuxDNS struct {
	open       func(context.Context) (resolvedBus, error)
	index      func(iface string) (int32, error)
	ip         linuxRunner
	resolvConf string
}

// LinuxDNS routes hsulab.internal to the loopback resolver through runtime settings that systemd-resolved
// keeps for hsulab0 alone. They end with the interface, which the kernel removes when the daemon stops or
// crashes. No file is written, and no other link and no global setting is changed. Without systemd-resolved it
// reports an error and changes nothing.
func LinuxDNS(ctx context.Context, iface string, lookup func(string) netip.Addr) error {
	run, err := linuxIPCommand()
	if err != nil {
		return err
	}
	d := linuxDNS{open: openResolved, index: linkIndex, ip: run, resolvConf: "/etc/resolv.conf"}
	return serveDNS(ctx, linuxDNSAddress, lookup, func(ctx context.Context, port uint16) error {
		return d.publish(ctx, iface, port)
	})
}

func linkIndex(name string) (int32, error) {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return int32(link.Index), nil //nolint:gosec // the kernel's ifindex is a positive int32
}

func (d linuxDNS) publish(ctx context.Context, iface string, port uint16) error {
	if iface != linuxTunnelName || port == 0 {
		return errors.New("invalid DNS interface or port")
	}
	index, err := d.index(iface)
	if err != nil {
		return err
	}
	changed, err := d.register(ctx, index, port)
	if changed {
		defer d.revert(ctx, iface, index)
	}
	if err != nil {
		return err
	}
	if !usesResolvedStub(d.resolvConf) {
		slog.Warn("Connect names work only in programs that ask systemd-resolved: /etc/resolv.conf does not point to it")
	}
	// systemd-resolved keeps per-link settings in /run across its own restart, so there is nothing to renew.
	<-ctx.Done()
	return nil
}

// register reports whether the link may have been changed, also when it fails.
func (d linuxDNS) register(ctx context.Context, index int32, port uint16) (changed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, resolvedSetupLimit)
	defer cancel()
	bus, err := d.open(ctx)
	if err != nil {
		return false, err
	}
	defer bus.Close()
	if err := foreignZone(ctx, bus); err != nil {
		return false, err
	}
	// Host scope keeps the address out of source selection. It never leaves this interface.
	if _, err := d.ip(ctx, "-4", "address", "add", linuxHost(linuxDNSAddress), "dev", linuxTunnelName, "scope", "host", "noprefixroute"); err != nil {
		return false, err
	}
	changed = true
	// Default route off comes first: a link with a server and no domain would otherwise receive every query.
	// The server speaks plain DNS on loopback, so a global DNS-over-TLS or strict DNSSEC setting must not apply
	// to this link. The zone is routing-only: a search domain would change how every short name on the host is
	// completed and would appear in resolved's resolv.conf.
	server := resolvedServer{Family: unix.AF_INET, Address: linuxDNSAddress.AsSlice(), Port: port}
	for _, step := range []struct {
		method string
		value  any
	}{
		{"SetLinkDefaultRoute", false},
		{"SetLinkDNSOverTLS", "no"},
		{"SetLinkDNSSEC", "no"},
		{"SetLinkDNSEx", []resolvedServer{server}},
		{"SetLinkDomains", []resolvedDomain{{Domain: meshZone, RouteOnly: true}}},
	} {
		if _, err := bus.Call(ctx, resolvedPath, resolvedManager+"."+step.method, index, step.value); err != nil {
			if isDBusError(err, "org.freedesktop.DBus.Error.UnknownMethod") {
				return changed, errResolvedVersion
			}
			if isDBusError(err, resolvedName+".LinkBusy") {
				return changed, errors.New("systemd-networkd manages hsulab0: exclude it from the .network files to use Connect names")
			}
			return changed, fmt.Errorf("systemd-resolved %s: %w", step.method, err)
		}
	}
	return true, verifyLink(ctx, bus, index, server)
}

// verifyLink waits until resolved shows the settings and uses the link for DNS.
func verifyLink(ctx context.Context, bus resolvedBus, index int32, want resolvedServer) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var path dbus.ObjectPath
	out, err := bus.Call(ctx, resolvedPath, resolvedManager+".GetLink", index)
	if err != nil {
		return fmt.Errorf("systemd-resolved GetLink: %w", err)
	}
	if err := dbus.Store(out, &path); err != nil {
		return err
	}
	for {
		var servers []resolvedServer
		var domains []resolvedDomain
		var defaultRoute bool
		var scopes uint64
		err := errors.Join(
			property(ctx, bus, path, resolvedLink, "DNSEx", &servers),
			property(ctx, bus, path, resolvedLink, "Domains", &domains),
			property(ctx, bus, path, resolvedLink, "DefaultRoute", &defaultRoute),
			property(ctx, bus, path, resolvedLink, "ScopesMask", &scopes),
		)
		if err == nil && !defaultRoute && scopes&resolvedDNSScope != 0 &&
			len(servers) == 1 && bytes.Equal(servers[0].Address, want.Address) && servers[0].Port == want.Port &&
			len(domains) == 1 && isMeshZone(domains[0].Domain) && domains[0].RouteOnly {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("systemd-resolved did not take over the hsulab0 settings")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// foreignZone refuses when anyone else already configured the zone: globally, on any link, or as a DNS
// delegate (systemd 258 and later).
func foreignZone(ctx context.Context, bus resolvedBus) error {
	conflict := errors.New("another " + meshZone + " configuration exists in systemd-resolved, refusing to replace it")
	var links []resolvedLinkDomain
	if err := property(ctx, bus, resolvedPath, resolvedManager, "Domains", &links); err != nil {
		return err
	}
	for _, row := range links {
		if isMeshZone(row.Domain) {
			return conflict
		}
	}
	out, err := bus.Call(ctx, resolvedPath, resolvedManager+".ListDelegates")
	if isDBusError(err, "org.freedesktop.DBus.Error.UnknownMethod") {
		return nil
	}
	if err != nil {
		return fmt.Errorf("systemd-resolved ListDelegates: %w", err)
	}
	var delegates []resolvedDelegateRow
	if err := dbus.Store(out, &delegates); err != nil {
		return err
	}
	for _, row := range delegates {
		var domains []resolvedDomain
		if err := property(ctx, bus, row.Path, resolvedDelegate, "Domains", &domains); err != nil {
			return err
		}
		for _, domain := range domains {
			if isMeshZone(domain.Domain) {
				return conflict
			}
		}
	}
	return nil
}

// revert covers a resolver that stops while hsulab0 stays. When the interface is already gone, resolved
// dropped the settings with it.
func (d linuxDNS) revert(ctx context.Context, iface string, index int32) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), resolvedRevertLimit)
	defer cancel()
	if now, err := d.index(iface); err != nil || now != index {
		return
	}
	defer func() {
		_, _ = d.ip(ctx, "-4", "address", "del", linuxHost(linuxDNSAddress), "dev", linuxTunnelName)
	}()
	bus, err := d.open(ctx)
	if err != nil {
		return
	}
	defer bus.Close()
	_, _ = bus.Call(ctx, resolvedPath, resolvedManager+".RevertLink", index)
}

func property(ctx context.Context, bus resolvedBus, path dbus.ObjectPath, iface, name string, value any) error {
	out, err := bus.Call(ctx, path, "org.freedesktop.DBus.Properties.Get", iface, name)
	if err != nil {
		return fmt.Errorf("systemd-resolved %s: %w", name, err)
	}
	var v dbus.Variant
	if err := dbus.Store(out, &v); err != nil {
		return err
	}
	return v.Store(value)
}

func isMeshZone(domain string) bool {
	return strings.EqualFold(strings.TrimSuffix(domain, "."), meshZone)
}

func isDBusError(err error, name string) bool {
	var e dbus.Error
	return errors.As(err, &e) && e.Name == name
}

// usesResolvedStub reports whether programs that read resolv.conf themselves reach systemd-resolved.
func usesResolvedStub(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(raw)) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" && (f[1] == "127.0.0.53" || f[1] == "127.0.0.54") {
			return true
		}
	}
	return false
}

type systemResolved struct {
	*dbus.Conn
	owner string
}

// openResolved connects to a running systemd-resolved of this network namespace. It never starts the service.
func openResolved(ctx context.Context) (resolvedBus, error) {
	conn, err := dbus.Connect("unix:path="+systemBusSocket, dbus.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("systemd-resolved is not available: %w", err)
	}
	b := &systemResolved{Conn: conn}
	if err := b.check(ctx); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return b, nil
}

// check pins the current owner of the name. A container may see the host's bus but has its own interface
// numbers, so a resolver in another network namespace must not be given ours.
func (b *systemResolved) check(ctx context.Context) error {
	var pid uint32
	bus := b.BusObject()
	if err := bus.CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, resolvedName).Store(&b.owner); err != nil {
		return fmt.Errorf("systemd-resolved is not running: %w", err)
	}
	if err := bus.CallWithContext(ctx, "org.freedesktop.DBus.GetConnectionUnixProcessID", 0, b.owner).Store(&pid); err != nil {
		return err
	}
	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil || strings.TrimSpace(string(comm)) != "systemd-resolve" { // the kernel keeps 15 characters
		return errors.New("systemd-resolved runs outside this container")
	}
	theirs, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return fmt.Errorf("check the network namespace of systemd-resolved: %w", err)
	}
	ours, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return err
	}
	if ours != theirs {
		return errors.New("systemd-resolved runs in another network namespace")
	}
	return nil
}

func (b *systemResolved) Call(ctx context.Context, path dbus.ObjectPath, method string, args ...any) ([]any, error) {
	call := b.Object(b.owner, path).CallWithContext(ctx, method, dbus.FlagNoAutoStart, args...)
	return call.Body, call.Err
}
