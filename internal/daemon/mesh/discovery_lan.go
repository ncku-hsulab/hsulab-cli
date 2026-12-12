//go:build connect2

package mesh

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
)

var meshNetwork = netip.MustParsePrefix("10.77.0.0/16")

func privateLAN(addr netip.Addr) bool {
	return addr.Is4() && addr.IsPrivate() && !meshNetwork.Contains(addr)
}

// Ignore loopback, tunnels and interfaces without a usable private IPv4 prefix.
// Keep every local address for self-address rejection, even when the signed
// offer is limited to a subset.
func lanInterfaces() []netip.Prefix {
	var out []netip.Prefix
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagBroadcast == 0 ||
			iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, raw := range addrs {
			p, err := netip.ParsePrefix(raw.String())
			if err != nil || !privateLAN(p.Addr()) || p.Bits() < 8 || p.Bits() > 30 {
				continue
			}
			if !slices.ContainsFunc(out, func(previous netip.Prefix) bool { return previous.Addr() == p.Addr() }) {
				out = append(out, p)
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

// Prefer the pair with the longest common address prefix. Resolve ties using
// the same unordered address pair on both hosts, regardless of interface order.
func selectLAN(interfaces []netip.Prefix, local, remote []netip.AddrPort) netip.AddrPort {
	var best netip.AddrPort
	var bestDistance uint32
	var bestLow netip.Addr
	for _, dst := range remote {
		ip := dst.Addr()
		if !privateLAN(ip) || slices.ContainsFunc(interfaces, func(p netip.Prefix) bool { return p.Addr() == ip }) {
			continue
		}
		for _, p := range interfaces {
			if !p.Contains(ip) || !slices.ContainsFunc(local, func(ep netip.AddrPort) bool { return ep.Addr() == p.Addr() }) {
				continue
			}
			a, b := p.Addr().As4(), ip.As4()
			x, y := binary.BigEndian.Uint32(a[:]), binary.BigEndian.Uint32(b[:])
			mask := ^uint32(0) >> p.Bits()
			if y&mask == 0 || y&mask == mask {
				continue
			}
			distance := x ^ y
			low := p.Addr()
			if ip.Less(low) {
				low = ip
			}
			if !best.IsValid() || distance < bestDistance || (distance == bestDistance && low.Less(bestLow)) {
				best, bestDistance, bestLow = dst, distance, low
			}
		}
	}
	return best
}
