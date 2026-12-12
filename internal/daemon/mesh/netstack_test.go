//go:build connect2

package mesh

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func testStacks(t *testing.T, oneWay bool) (*Userspace, *Userspace) {
	t.Helper()
	a, b := makeEndpoint(t, "a", "10.77.1.1"), makeEndpoint(t, "b", "10.77.1.2")
	if oneWay {
		// No inbound grant on the initiator. Only tracked replies can reach it.
		pin, doc := signed(t, docs.Policy{Type: docs.PolicyType, Machine: "a", Version: 1, Grants: []docs.Grant{}})
		p, err := docs.VerifyPolicy(doc, identity.Authority{Keys: []policy.PinnedKey{pin}}, "a", docs.Head{})
		if err != nil {
			t.Fatal(err)
		}
		empty := authz.NewTarget(p, "owner")
		a.policy.Store(&empty)
	}
	l, r := net.Pipe()
	open := func(local, peer *endpoint, st net.Conn) *Userspace {
		activity, err := OpenActivity("", local.peer.Binding.Node(), func() authz.Target { return *local.policy.Load() })
		if err != nil {
			t.Fatal(err)
		}
		u, err := OpenUserspace(local.peer.Binding, PeerStream{Peer: peer.peer, Stream: st}, local.private, activity)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = u.Close(); _ = activity.Close() })
		return u
	}
	return open(a, b, l), open(b, a, r)
}

func TestMeshUserspace(t *testing.T) {
	a, b := testStacks(t, false)
	for _, u := range []*Userspace{a, b} {
		if _, err := u.DialContext(t.Context(), "tcp", "127.0.0.1:80"); err == nil {
			t.Fatal("non-peer dial")
		}
		c, err := u.stack.DialPingAddr(u.local, u.peer)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err = c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err = c.Write([]byte{8, 0, 0, 0, 0, 0, 0, 1}); err != nil {
			t.Fatal(err)
		}
		var buf [128]byte
		n, err := c.Read(buf[:])
		if err != nil || n < 8 || buf[0] != 0 || buf[7] != 1 {
			t.Fatalf("echo reply %d: %v", n, err)
		}
	}
}

func TestMeshIperf(t *testing.T) {
	if os.Getenv("HSULAB_TEST_IPERF") != "1" {
		t.Skip("opt-in one second local iperf3")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	a, b := testStacks(t, true)
	local := func() net.Listener {
		l, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	proxy := local()
	defer proxy.Close()
	upstream := local()
	dst := upstream.Addr().String()
	_, port, _ := net.SplitHostPort(dst)
	_ = upstream.Close()
	srv := exec.CommandContext(ctx, "iperf3", "-s", "-1", "-B", "127.0.0.1", "-p", port)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = srv.Wait() }()
	overlay, err := b.ListenTCP(5201)
	if err != nil {
		t.Fatal(err)
	}
	defer overlay.Close()
	bridge := func(l net.Listener, dial func() (net.Conn, error)) {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				peer, e := dial()
				if e != nil {
					return
				}
				defer peer.Close()
				go func() { _, _ = io.Copy(peer, c); _ = peer.Close() }()
				_, _ = io.Copy(c, peer)
			}()
		}
	}
	go bridge(proxy, func() (net.Conn, error) { return a.DialContext(ctx, "tcp", netip.AddrPortFrom(a.peer, 5201).String()) })
	go bridge(overlay, func() (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp4", dst) })
	time.Sleep(120 * time.Millisecond)
	cli := exec.CommandContext(ctx, "iperf3", "-c", "127.0.0.1", "-p", strconv.Itoa(proxy.Addr().(*net.TCPAddr).Port), "-t", "1", "-J")
	raw, err := cli.Output()
	var report struct {
		End struct {
			Received struct {
				BPS float64 `json:"bits_per_second"`
			} `json:"sum_received"`
		} `json:"end"`
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &report) != nil || err != nil || report.End.Received.BPS <= 0 {
		t.Fatalf("iperf3: %v %s", err, report.Error)
	}
	t.Logf("loopback TCP adapters + two userspace WireGuard stacks: %.1f Mbit/s", report.End.Received.BPS/1e6)
}
