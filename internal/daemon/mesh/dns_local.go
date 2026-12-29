//go:build connect2

package mesh

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// One immutable index per verified view. The resolver must never take the
// controller lock, since shutdown joins the DNS worker under that lock.
type dnsEntry struct {
	ip      netip.Addr
	link    *controllerPeer
	allowed func() bool
	// self is this machine's own name. It needs no link and no grant.
	self bool
}
type dnsTable map[string]dnsEntry

func (g *generation) publishDNS(id string) {
	index := make(dnsTable, len(g.peers))
	for name, m := range g.snapshot.Machines {
		if name == id {
			index[m.Policy.Enrollment().Name] = dnsEntry{ip: m.Address, self: true}
			continue
		}
		link := g.peers[m.Pin.ID]
		if link == nil {
			continue
		}
		name := m.Policy.Enrollment().Name
		target := meshTarget(m, link.groups, g.revoked)
		self := g.facts[id]
		index[name] = dnsEntry{ip: m.Address, link: link, allowed: func() bool { return target.DialGrant(self, id, time.Now()) != "" }}
	}
	for _, link := range g.peers {
		if link.external == nil || (!link.dial && !link.external.reciprocal) {
			continue
		}
		if name := link.external.card.Enrollment.Name; name != "" {
			// Another account's machine may share this machine's name. The local name stays local.
			if !index[name].self {
				index[name] = dnsEntry{ip: link.runtime.Handshake.Remote.IP, link: link}
			}
		}
	}
	g.dns.Store(&index)
}

func (g *generation) lookupDNS(label string) netip.Addr {
	table := g.dns.Load()
	if table == nil || g.ctx.Err() != nil {
		return netip.Addr{}
	}
	e := (*table)[label]
	if e.self {
		if g.stack.Binding().Valid(time.Now()) && g.stack.Binding().Address() == e.ip {
			return e.ip
		}
		return netip.Addr{}
	}
	if e.link == nil || !e.link.runtime.valid() {
		return netip.Addr{}
	}
	h := e.link.runtime.Handshake
	if e.allowed != nil {
		// A receive-only link does not grant access to its source.
		if !e.allowed() {
			return netip.Addr{}
		}
	}
	n := g.stack.node
	n.gate.mu.Lock()
	r := n.peers[e.ip]
	n.gate.mu.Unlock()
	if r == nil || r.peer.Binding.Node() != h.Remote.Machine || !(SSHGate{Node: n}).attached(e.ip, r, time.Now()) {
		return netip.Addr{}
	}
	return e.ip
}

// Both transports bind the same port of one IPv4 loopback address. DNS
// registration lives only while publish is active and cannot outlive the listener.
func serveDNS(ctx context.Context, at netip.Addr, lookup func(string) netip.Addr, publish func(context.Context, uint16) error) error {
	return serveDNSAt(ctx, net.ListenConfig{}, netip.AddrPortFrom(at, 0), lookup, publish)
}

func serveDNSAt(ctx context.Context, lc net.ListenConfig, at netip.AddrPort, lookup func(string) netip.Addr, publish func(context.Context, uint16) error) error {
	if !at.Addr().Is4() || !at.Addr().IsLoopback() {
		return errors.New("the resolver listens on loopback only")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ln, err := lc.Listen(ctx, "tcp4", at.String())
	if err != nil {
		return err
	}
	defer ln.Close()
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	udp, err := lc.ListenPacket(ctx, "udp4", addr.String())
	if err != nil {
		return err
	}
	defer udp.Close()
	var wg sync.WaitGroup
	wg.Go(func() {
		defer cancel()
		buf := make([]byte, 4097)
		for {
			n, peer, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if n > 4096 {
				continue
			}
			reply, e := answerDNS(buf[:n], lookup)
			if e == nil {
				_, _ = udp.WriteTo(reply, peer)
			}
		}
	})
	slots := make(chan struct{}, 16)
	wg.Go(func() {
		defer cancel()
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				wg.Go(func() {
					defer func() { <-slots }()
					serveTCPDNS(ctx, c, lookup)
				})
			default:
				_ = c.Close()
			}
		}
	})
	err = publish(ctx, addr.Port())
	cancel()
	_ = ln.Close()
	_ = udp.Close()
	wg.Wait()
	return err
}

func serveTCPDNS(ctx context.Context, c net.Conn, lookup func(string) netip.Addr) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	for {
		if c.SetDeadline(time.Now().Add(3*time.Second)) != nil {
			return
		}
		var length [2]byte
		if _, e := io.ReadFull(c, length[:]); e != nil {
			return
		}
		size := binary.BigEndian.Uint16(length[:])
		if size < 12 || size > 4096 {
			return
		}
		q := make([]byte, size)
		if _, e := io.ReadFull(c, q); e != nil {
			return
		}
		reply, e := answerDNS(q, lookup)
		n := len(reply)
		if e != nil || n < 12 || n > 4096 {
			return
		}
		binary.BigEndian.PutUint16(length[:], uint16(n))
		if _, e = c.Write(append(length[:], reply...)); e != nil {
			return
		}
	}
}
