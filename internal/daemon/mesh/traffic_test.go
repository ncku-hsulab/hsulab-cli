//go:build connect2

package mesh

import (
	"net/netip"
	"testing"
	"time"
)

func TestMeshTrafficRates(t *testing.T) {
	var m linkTraffic
	now := time.Now()
	if first := m.sample("peer", now); first.Path != "unknown" || first.TxBps != 0 || first.RxBps != 0 {
		t.Fatalf("unused link: %+v", first)
	}
	m.sent(PathLAN, 120)
	m.sent(PathPunch, 40)
	m.rx.Add(80)
	next := m.sample("peer", now.Add(2*time.Second))
	if next.Path != "direct" || next.TxBytes != 160 || next.RxBytes != 80 || next.TxBps != 80 || next.RxBps != 40 {
		t.Fatalf("bad rates: %+v", next)
	}
	idle := m.sample("peer", now.Add(5*time.Second))
	if idle.Path != "direct" || idle.TxBytes != 160 || idle.RxBytes != 80 || idle.TxBps != 0 || idle.RxBps != 0 {
		t.Fatalf("idle link: %+v", idle)
	}
}

func TestMeshTrafficWatch(t *testing.T) {
	const id = "11111111-2222-4333-8444-555555555555"
	n := &Node{peers: make(map[netip.Addr]*remote)}
	c := &Controller{active: &generation{ctx: t.Context(), stack: &Userspace{node: n}}}
	attach := func(name, ip string) *link {
		peer := makeEndpoint(t, name, ip).peer
		l := &link{done: make(chan struct{})}
		n.peers[peer.Binding.Address()] = &remote{peer: peer, link: l}
		return l
	}
	attach("not-a-uuid", "10.77.2.3")
	link := attach(id, "10.77.2.4")
	link.traffic.sent(PathLAN, 200)
	if c.MeshTraffic() != nil {
		t.Fatal("reported without a watcher")
	}
	c.SetTrafficWatch(true)
	first := c.MeshTraffic()
	if len(first) != 1 || first[0].PeerId != id || first[0].TxBytes != 200 || first[0].TxBps != 0 || first[0].Path != "lan" {
		t.Fatalf("unexpected start: %+v", first)
	}
	c.SetTrafficWatch(false)
	link.traffic.sent(PathRelay, 64)
	if c.MeshTraffic() != nil {
		t.Fatal("reported after unwatch")
	}
	c.SetTrafficWatch(true)
	second := c.MeshTraffic()
	if len(second) != 1 || second[0].TxBytes != 264 || second[0].TxBps != 0 || second[0].Path != "relay" {
		t.Fatalf("attributed earlier traffic to a new watch: %+v", second)
	}
	close(link.done)
	if len(c.MeshTraffic()) != 0 {
		t.Fatal("reported disconnected link")
	}
	attach(id, "10.77.2.4")
	again := c.MeshTraffic()
	if len(again) != 1 || again[0].TxBytes != 0 || again[0].Path != "unknown" {
		t.Fatalf("reattached peer inherited traffic: %+v", again)
	}
}
