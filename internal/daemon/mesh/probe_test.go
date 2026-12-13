//go:build connect2

package mesh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

func TestMeshProbeSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local := makeEndpoint(t, "left", "10.77.1.1").peer.Binding
		peer := makeEndpoint(t, "right", "10.77.1.2").peer.Binding
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pin, err := policy.NewEd25519Key(pub)
		if err != nil {
			t.Fatal(err)
		}
		s := NewPathSelector(local, peer, pin)
		lan := netip.MustParseAddrPort("[2001:db8::7]:9000")
		punch := netip.MustParseAddrPort("192.0.2.7:9000")
		var options atomic.Pointer[ProbeCandidates]
		options.Store(&ProbeCandidates{LAN: lan, Punch: punch})
		var drop, truncate atomic.Bool
		exchange := func(ctx context.Context, req protocol.Probe, n int) (netip.AddrPort, policy.Envelope, int, error) {
			if drop.Load() && req.Endpoint == lan {
				<-ctx.Done()
				return netip.AddrPort{}, policy.Envelope{}, 0, ctx.Err()
			}
			if n != 0 {
				if n != 1452 || req.Endpoint != lan {
					t.Errorf("invalid size probe %d %v", n, req.Endpoint)
				}
				if truncate.Load() {
					n--
				}
			}
			raw, err := jcs.Marshal(req)
			if err != nil {
				return netip.AddrPort{}, policy.Envelope{}, 0, err
			}
			sig, err := policy.SignEd25519(pin, priv, raw)
			return req.Endpoint, policy.NewEnvelope(raw, sig), n, err
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go s.RunProbes(ctx, func() ProbeCandidates { return *options.Load() }, exchange)
		check := func(after time.Duration, kind PathKind, mtu int) {
			t.Helper()
			time.Sleep(after)
			synctest.Wait()
			if p, ok := s.Current(time.Now()); !ok || p.Kind != kind || p.MTU != mtu {
				t.Fatalf("unexpected path %+v", p)
			}
		}
		check(0, PathLAN, 1420)
		truncate.Store(true)
		check(PathProbeInterval, PathLAN, 1280)
		drop.Store(true)
		check(PathProbeInterval+probeTimeout, PathPunch, 1280)
		options.Store(&ProbeCandidates{})
		check(PathProbeInterval-probeTimeout, PathRelay, 1280)
		drop.Store(false)
		truncate.Store(false)
		options.Store(&ProbeCandidates{LAN: lan})
		check(PathProbeInterval, PathLAN, 1420)
		cancel()
		check(0, PathRelay, 1280)
	})
}

// Translate only the peer's test address. The protocol rejects loopback as
// a discovery result, and no packets in this test may leave the test host.
type loopbackProbe struct {
	*net.UDPConn
	peer, mapped netip.AddrPort
}

func (c loopbackProbe) ReadFromUDPAddrPort(buf []byte) (int, netip.AddrPort, error) {
	n, src, err := c.UDPConn.ReadFromUDPAddrPort(buf)
	if src == c.peer {
		src = c.mapped
	}
	return n, src, err
}

func (c loopbackProbe) WriteToUDPAddrPort(buf []byte, dst netip.AddrPort) (int, error) {
	if dst != c.mapped {
		return 0, errors.New("unexpected destination")
	}
	return c.UDPConn.WriteToUDPAddrPort(buf, c.peer)
}

func loopbackPaths(t *testing.T, left, right protocol.Binding) (*Direct, *Direct) {
	t.Helper()
	setup := func() (*net.UDPConn, *keys.Identity, policy.PinnedKey) {
		t.Helper()
		_, sk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		id := &keys.Identity{Ed25519Private: sk}
		pin, err := id.PinnedKey()
		if err != nil {
			t.Fatal(err)
		}
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c, id, pin
	}
	a, aid, apin := setup()
	b, bid, bpin := setup()
	start := func(local, peer protocol.Binding, id *keys.Identity, pin policy.PinnedKey, c, remote *net.UDPConn, ip string) *Direct {
		t.Helper()
		ep := remote.LocalAddr().(*net.UDPAddr).AddrPort()
		dst := netip.AddrPortFrom(netip.MustParseAddr(ip), ep.Port())
		d, err := NewProbedDirect(loopbackProbe{c, ep, dst}, local, peer, pin, id, func() ProbeCandidates { return ProbeCandidates{LAN: dst} })
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	x := start(left, right, aid, bpin, a, b, "10.70.1.2")
	y := start(right, left, bid, apin, b, a, "10.70.1.1")
	return x, y
}

func TestMeshProbeLoopback(t *testing.T) {
	left := makeEndpoint(t, "left", "10.77.1.1").peer.Binding
	right := makeEndpoint(t, "right", "10.77.1.2").peer.Binding
	x, y := loopbackPaths(t, left, right)
	for _, d := range []*Direct{x, y} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if _, _, err := d.Conn.ReadFromUDPAddrPort(make([]byte, 2048)); err == nil {
				t.Error("probe delivered to WireGuard")
			}
		}()
		t.Cleanup(func() { _ = d.Conn.Close(); <-done })
	}
	waitLAN(t, x, y)
}

func waitLAN(t *testing.T, x, y *Direct) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		p, _ := x.Selector.Current(time.Now())
		q, _ := y.Selector.Current(time.Now())
		if p.MTU == 1420 && q.MTU == 1420 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no LAN MTU proof: %+v %+v", p, q)
		}
		time.Sleep(time.Millisecond)
	}
}

// Disconnect both UDP sockets after a real WireGuard TCP handshake. The
// existing TCP connection must continue over the original relay streams.
func TestMeshTCPDirectLoss(t *testing.T) {
	a, b := makeEndpoint(t, "left", "10.77.1.1"), makeEndpoint(t, "right", "10.77.1.2")
	x, y := loopbackPaths(t, a.peer.Binding, b.peer.Binding)
	l, r := net.Pipe()
	start := func(local, peer *endpoint, stream net.Conn, d *Direct) *Userspace {
		t.Helper()
		u, err := OpenUserspace(local.peer.Binding, PeerStream{Peer: peer.peer, Stream: stream, Direct: d}, local.private, poolActivity(t, local))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = u.Close() })
		return u
	}
	left, right := start(a, b, l, x), start(b, a, r, y)
	waitLAN(t, x, y)
	ln, err := right.ListenTCP(8080)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client, err := left.DialContext(ctx, "tcp", netip.AddrPortFrom(right.local, 8080).String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	deadline, _ := ctx.Deadline()
	_ = client.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)
	check := func(data string) {
		t.Helper()
		if _, err := io.WriteString(client, data); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(data))
		if _, err := io.ReadFull(server, buf); err != nil || string(buf) != data {
			t.Fatalf("transfer %s: %v", data, err)
		}
	}
	check("direct")
	_ = x.Conn.Close()
	_ = y.Conn.Close()
	check("relay")
	for _, d := range []*Direct{x, y} {
		if p, ok := d.Selector.Current(time.Now()); !ok || p.Kind != PathRelay {
			t.Fatal("missing relay fallback")
		}
	}
}
