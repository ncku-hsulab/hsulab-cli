//go:build connect2

package mesh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestMeshPath(t *testing.T) {
	local := makeEndpoint(t, "a", "10.77.1.1").peer.Binding
	peer := makeEndpoint(t, "b", "10.77.1.2").peer.Binding
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	s := NewPathSelector(local, peer, pin)
	now := time.Now()
	lan := netip.MustParseAddrPort("10.70.1.1:9000")
	punch := netip.MustParseAddrPort("192.0.2.1:9000")
	check := func(kind PathKind, mtu int) Path {
		t.Helper()
		p, ok := s.Current(now)
		if !ok || p.Kind != kind || p.MTU != mtu {
			t.Fatalf("got %+v live=%v, want kind %d MTU %d", p, ok, kind, mtu)
		}
		return p
	}
	probe := func(kind PathKind, ep netip.AddrPort) (protocol.Probe, policy.Envelope) {
		t.Helper()
		req, ok := s.BeginProbe(kind, ep, now, now.Add(time.Second))
		if !ok {
			t.Fatal("challenge refused")
		}
		data, err := jcs.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := policy.SignEd25519(pin, priv, data)
		if err != nil {
			t.Fatal(err)
		}
		return req, policy.NewEnvelope(data, sig)
	}
	check(PathRelay, 1280)
	req, env := probe(PathPunch, punch)
	_, wrong := signed(t, req)
	if s.AcceptProbe(PathPunch, punch, wrong, now) || s.AcceptProbe(PathPunch, lan, env, now) {
		t.Fatal("untrusted route")
	}
	check(PathRelay, 1280)
	if !s.AcceptProbe(PathPunch, punch, env, now) || s.AcceptProbe(PathPunch, punch, env, now) {
		t.Fatal("expected single-use challenge")
	}
	if s.ConfirmLANMTU(check(PathPunch, 1280), now) {
		t.Fatal("raised punched path MTU")
	}
	activateLAN := func() {
		t.Helper()
		_, env := probe(PathLAN, lan)
		if !s.AcceptProbe(PathLAN, lan, env, now) {
			t.Fatal("LAN proof refused")
		}
	}
	activateLAN()
	first := check(PathLAN, 1280)
	if !s.ConfirmLANMTU(first, now) {
		t.Fatal("LAN negotiation refused")
	}
	check(PathLAN, 1420)
	activateLAN()
	s.Fail(first)
	check(PathLAN, 1420)

	packet := []byte("wireguard ciphertext")
	var sent []netip.AddrPort
	kind, err := s.Send(packet, func(ep netip.AddrPort, _ []byte) error {
		sent = append(sent, ep)
		return net.ErrClosed
	}, func(data []byte) error {
		if !bytes.Equal(data, packet) {
			t.Fatal("changed packet")
		}
		sent = append(sent, netip.AddrPort{})
		return nil
	})
	if err != nil || kind != PathRelay || len(sent) != 3 || sent[0] != lan || sent[1] != punch || sent[2].IsValid() {
		t.Fatalf("fallback %v: %v", sent, err)
	}
	check(PathRelay, 1280)
	activateLAN()
	if s.ConfirmLANMTU(first, now) {
		t.Fatal("stale negotiation")
	}
	check(PathLAN, 1280)
	now = now.Add(PathProbeInterval)
	_, late := probe(PathLAN, lan)
	check(PathLAN, 1280)
	now = now.Add(time.Second)
	if s.AcceptProbe(PathLAN, lan, late, now) {
		t.Fatal("expired probe")
	}
	check(PathRelay, 1280)
	activateLAN()
	if _, ok := s.Current(peer.Expires()); ok {
		t.Fatal("expired binding")
	}
	s.Revoke()
	if _, err := s.Send(packet, nil, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatal("sent after revocation")
	}
}
