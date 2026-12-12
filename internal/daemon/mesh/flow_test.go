//go:build connect2

package mesh

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
)

type flowTUN struct {
	tun.Device
	out       []byte
	delivered int
}

func (d *flowTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	sizes[0] = copy(bufs[0][offset:], d.out)
	return 1, nil
}

func (d *flowTUN) Write(_ [][]byte, _ int) (int, error) {
	d.delivered++
	return 1, nil
}

func TestMeshFlowUDP(t *testing.T) {
	a, b := makeEndpoint(t, "local", "10.77.1.1"), makeEndpoint(t, "remote", "10.77.1.2")
	src, dst := a.peer.Binding.Address(), b.peer.Binding.Address()
	d := &flowTUN{}
	policy := *a.policy.Load()
	policy.Revoked = map[string]bool{"owner": true}
	g := &filteredTUN{
		Device: d, local: a.peer.Binding, policy: func() authz.Target { return policy },
		peers: map[netip.Addr]*remote{dst: {peer: b.peer}}, used: make(map[string]time.Time),
	}
	udp := func(from, to netip.Addr, sport, dport uint16) []byte {
		raw := tuntest.Ping(to, from)
		raw[9] = 17
		binary.BigEndian.PutUint16(raw[20:], sport)
		binary.BigEndian.PutUint16(raw[22:], dport)
		binary.BigEndian.PutUint16(raw[24:], uint16(len(raw)-20))
		return raw
	}
	send := func() {
		t.Helper()
		d.out = udp(src, dst, 50000, 9000)
		sizes := []int{0}
		if _, err := g.Read([][]byte{make([]byte, 100)}, sizes, 16); err != nil || sizes[0] == 0 {
			t.Fatal("outgoing UDP lost")
		}
	}
	receive := func(port uint16, want bool) {
		t.Helper()
		before := d.delivered
		_, err := g.Write([][]byte{udp(dst, src, port, 50000)}, 0)
		if err != nil || (d.delivered > before) != want {
			t.Fatalf("reply port %d, want delivery %t", port, want)
		}
	}
	receive(9000, false)
	send()
	receive(9001, false)
	receive(9000, true)
	if len(g.used) != 0 {
		t.Fatal("reply refreshed a grant")
	}
	g.revokeFlows(dst)
	receive(9000, false)
	policy.Revoked = nil
	receive(9000, true)
	send()
	policy.Revoked = map[string]bool{"owner": true}
	receive(9000, false)
}

func TestMeshFlowState(t *testing.T) {
	var f flowTable
	now := time.Now()
	k := flowKey{proto: "UDP", local: 50001, remote: 53}
	p := flowPacket{flowKey: k}
	f.sent(p, now)
	wrong := p
	wrong.key[0]++
	if f.reply(wrong, now) || f.reply(p, now.Add(udpLifetime)) {
		t.Fatal("wrong key or expired UDP accepted")
	}
	p.proto = "ICMP_ECHO"
	f.sent(p, now)
	p.echoReply = true
	wrong = p
	wrong.remote++
	if f.reply(wrong, now) || !f.reply(p, now) || f.reply(p, now) {
		t.Fatal("echo must match once")
	}
	p = flowPacket{flowKey: flowKey{proto: "TCP"}, flags: tcpSYN | tcpACK}
	f.sent(p, now)
	if f.reply(p, now) {
		t.Fatal("outgoing SYN-ACK opened a flow")
	}
	p.flags = tcpSYN
	f.sent(p, now)
	if f.reply(p, now) {
		t.Fatal("incoming SYN opened a new connection")
	}
	p.flags = tcpSYN | tcpACK
	if f.reply(p, now) {
		t.Fatal("wrong handshake acknowledgment")
	}
	p.ack = 1
	if !f.reply(p, now) {
		t.Fatal("missing SYN-ACK")
	}
	p.flags = tcpACK | tcpFIN
	f.sent(p, now)
	if !f.reply(p, now) {
		t.Fatal("missing peer FIN")
	}
	p.flags = tcpACK
	f.sent(p, now)
	if f.reply(p, now) {
		t.Fatal("closed TCP flow still active")
	}
}
