// Package netcheck inspects this machine's network position before a route is created: which
// local address the gateway could reach, whether it lies in a network the Portal approved, and
// whether anything listens on the port. The Portal re-validates everything; these checks only
// give an early, precise explanation.
package netcheck

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

// Candidate is a local address with the approved network that contains it, if any.
type Candidate struct {
	Interface string       `json:"interface"`
	Address   netip.Addr   `json:"address"`
	Network   netip.Prefix `json:"approvedNetwork,omitzero"`
	Label     string       `json:"approvedNetworkLabel,omitempty"`
	Approved  bool         `json:"approved"`
}

// ApprovedNetwork is a CIDR the Portal allows as an upstream.
type ApprovedNetwork struct {
	Prefix netip.Prefix
	Label  string
}

// ParseNetworks parses the Portal's approved CIDRs, skipping malformed entries.
func ParseNetworks(cidrs map[string]string) []ApprovedNetwork {
	networks := make([]ApprovedNetwork, 0, len(cidrs))
	for cidr, label := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		networks = append(networks, ApprovedNetwork{Prefix: prefix.Masked(), Label: label})
	}
	// Most specific first, so a /24 label wins over its /16.
	slices.SortFunc(networks, func(a, b ApprovedNetwork) int { return b.Prefix.Bits() - a.Prefix.Bits() })
	return networks
}

// LocalCandidates lists this machine's usable unicast addresses, approved ones first.
func LocalCandidates(networks []ApprovedNetwork, allowAny bool) ([]Candidate, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}
	var candidates []Candidate
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast() {
				continue
			}
			candidates = append(candidates, Classify(iface.Name, ip, networks, allowAny))
		}
	}
	slices.SortStableFunc(candidates, func(a, b Candidate) int {
		switch {
		case a.Approved == b.Approved:
			// Prefer IPv4: gateways and approved networks are mostly IPv4.
			if a.Address.Is4() != b.Address.Is4() {
				if a.Address.Is4() {
					return -1
				}
				return 1
			}
			return 0
		case a.Approved:
			return -1
		default:
			return 1
		}
	})
	return candidates, nil
}

// Classify matches one address against the approved networks.
func Classify(iface string, ip netip.Addr, networks []ApprovedNetwork, allowAny bool) Candidate {
	c := Candidate{Interface: iface, Address: ip}
	for _, network := range networks {
		if network.Prefix.Contains(ip) {
			c.Network, c.Label, c.Approved = network.Prefix, network.Label, true
			return c
		}
	}
	c.Approved = allowAny
	return c
}

// Listening reports whether something accepts TCP connections on addr:port from this machine.
func Listening(ctx context.Context, addr netip.Addr, port int) bool {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// ListeningLoopbackOnly reports whether the port answers on loopback but not on addr: the
// service is bound to 127.0.0.1 and the gateway cannot reach it.
func ListeningLoopbackOnly(ctx context.Context, addr netip.Addr, port int) bool {
	if Listening(ctx, addr, port) {
		return false
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	if addr.Is6() {
		loopback = netip.IPv6Loopback()
	}
	return Listening(ctx, loopback, port)
}
