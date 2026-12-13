//go:build connect2

package mesh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// net.Pipe preserves packet boundaries when each read buffer fits a full write.
type directPipe struct {
	net.Conn
	remote       netip.AddrPort
	fail, closed atomic.Bool
	writes       atomic.Int32
}

func (p *directPipe) ReadFromUDPAddrPort(buf []byte) (int, netip.AddrPort, error) {
	n, err := p.Read(buf)
	return n, p.remote, err
}

func (p *directPipe) WriteToUDPAddrPort(buf []byte, ep netip.AddrPort) (int, error) {
	if ep != p.remote || p.fail.Load() {
		return 0, net.ErrClosed
	}
	p.writes.Add(1)
	return p.Write(buf)
}

func (p *directPipe) Close() error {
	p.closed.Store(true)
	return p.Conn.Close()
}

func TestMeshPathDirectBind(t *testing.T) {
	a, b := makeEndpoint(t, "a", "10.77.1.0"), makeEndpoint(t, "b", "10.77.1.1")
	left, right := net.Pipe()
	x, y := net.Pipe()
	out := &directPipe{Conn: x, remote: netip.MustParseAddrPort("10.70.1.2:9000")}
	in := &directPipe{Conn: y, remote: netip.MustParseAddrPort("10.70.1.1:9000")}
	startPeer := func(local, peer *endpoint, stream net.Conn, udp *directPipe) (*Node, *PathSelector) {
		t.Helper()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pin, err := policy.NewEd25519Key(pub)
		if err != nil {
			t.Fatal(err)
		}
		s := NewPathSelector(local.peer.Binding, peer.peer.Binding, pin)
		now := time.Now()
		req, ok := s.BeginProbe(PathLAN, udp.remote, now, now.Add(time.Second))
		if !ok {
			t.Fatal("probe refused")
		}
		data, err := jcs.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := policy.SignEd25519(pin, priv, data)
		if err != nil {
			t.Fatal(err)
		}
		if !s.AcceptProbe(PathLAN, udp.remote, policy.NewEnvelope(data, sig), now) || s.accepts(netip.MustParseAddrPort("10.70.1.9:9000"), now) {
			t.Fatal("signed endpoint not enforced")
		}
		d := &Direct{Selector: s, Conn: udp}
		if d.valid(peer.peer.Binding, local.peer.Binding) {
			t.Fatal("reversed bindings accepted")
		}
		n, err := Start(local.nic.TUN(), local.private, local.peer.Binding, []PeerStream{{Peer: peer.peer, Stream: stream, Direct: d}}, func() authz.Target { return *local.policy.Load() })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(n.Close)
		return n, s
	}
	node, paths := startPeer(a, b, left, out)
	startPeer(b, a, right, in)
	dst := b.peer.Binding.Address()
	ping := tuntest.Ping(dst, a.peer.Binding.Address())
	transfer := func() {
		t.Helper()
		select {
		case a.nic.Outbound <- ping:
		case <-time.After(time.Second):
			t.Fatal("send blocked")
		}
		select {
		case got := <-b.nic.Inbound:
			if !bytes.Equal(got, ping) {
				t.Fatal("unexpected packet")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("packet lost")
		}
	}
	transfer()
	if out.writes.Load() == 0 || in.writes.Load() == 0 {
		t.Fatal("handshake bypassed direct bind")
	}
	l := node.peers[dst].link
	sample := func() (string, uint64, uint64) {
		// Reading the remote TUN can finish before the local write returns.
		l.send.Lock()
		defer l.send.Unlock()
		row := l.traffic.sample("peer", time.Now())
		return row.Path, row.TxBytes, row.RxBytes
	}
	path, tx, rx := sample()
	if path != "lan" || tx <= uint64(len(ping)) || rx == 0 {
		t.Fatalf("bad direct counters: %s %d %d", path, tx, rx)
	}
	out.fail.Store(true)
	transfer()
	if p, ok := paths.Current(time.Now()); !ok || p.Kind != PathRelay {
		t.Fatal("failed direct send did not fall back")
	}
	if current, total, _ := sample(); current != "relay" || total <= tx {
		t.Fatal("relay fallback not recorded")
	}
	node.Revoke(dst)
	if _, ok := paths.Current(time.Now()); ok || !out.closed.Load() {
		t.Fatal("direct path survived revocation")
	}
}
