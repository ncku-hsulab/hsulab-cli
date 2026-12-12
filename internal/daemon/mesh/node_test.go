//go:build connect2

package mesh

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/tuntest"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func signed(t *testing.T, v any) (policy.PinnedKey, policy.Envelope) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	data, err := jcs.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(pin, priv, data)
	if err != nil {
		t.Fatal(err)
	}
	return pin, policy.NewEnvelope(data, sig)
}

type endpoint struct {
	peer    authz.Peer
	private *ecdh.PrivateKey
	nic     *tuntest.ChannelTUN
	policy  atomic.Pointer[authz.Target]
}

func makeEndpoint(t *testing.T, name, ip string) *endpoint {
	t.Helper()
	addr := netip.MustParseAddr(ip)
	now := time.Now()
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin, env := signed(t, protocol.Key{Type: protocol.KeyType, Node: name, IP: addr, PublicKey: policy.EncodeBase64URL(sk.PublicKey().Bytes()), IssuedAt: policy.NewTimestamp(now), ExpiresAt: policy.NewTimestamp(now.Add(time.Hour))})
	binding, err := protocol.VerifyKey(env, pin, name, addr, now)
	if err != nil {
		t.Fatal(err)
	}
	g := docs.DefaultGrant("owner", docs.Grantee{Type: "owner-machines"}, docs.Ports{}, now)
	human, doc := signed(t, docs.Policy{Type: docs.PolicyType, Machine: name, Version: 1, Grants: []docs.Grant{g}})
	p, err := docs.VerifyPolicy(doc, identity.Authority{Keys: []policy.PinnedKey{human}}, name, docs.Head{})
	if err != nil {
		t.Fatal(err)
	}
	target := authz.NewTarget(p, "owner")
	e := &endpoint{peer: authz.Peer{Kind: "machine", Owner: "owner", Binding: binding}, private: sk, nic: tuntest.NewChannelTUN()}
	e.policy.Store(&target)
	return e
}

func (e *endpoint) start(t *testing.T, peer authz.Peer, stream net.Conn) *Node {
	t.Helper()
	node, err := Start(e.nic.TUN(), e.private, e.peer.Binding, []PeerStream{{Peer: peer, Stream: stream}}, func() authz.Target { return *e.policy.Load() })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Close)
	return node
}

func TestRelayOnly(t *testing.T) {
	a, b := makeEndpoint(t, "a", "10.77.1.0"), makeEndpoint(t, "b", "10.77.1.1")
	left, x := net.Pipe()
	right, y := net.Pipe()
	defer x.Close()
	defer y.Close()
	var wire bytes.Buffer
	copied := make(chan struct{})
	go func() { defer close(copied); _, _ = io.Copy(io.MultiWriter(&wire, y), x) }()
	go func() { _, _ = io.Copy(x, y) }()
	a.start(t, b.peer, left)
	dst := b.start(t, a.peer, right)
	srcIP, dstIP := a.peer.Binding.Address(), b.peer.Binding.Address()
	ping := tuntest.Ping(dstIP, srcIP)
	send := func(packet []byte) {
		t.Helper()
		select {
		case a.nic.Outbound <- packet:
		case <-time.After(2 * time.Second):
			t.Fatal("send blocked")
		}
	}
	read := func(want []byte) {
		t.Helper()
		select {
		case got := <-b.nic.Inbound:
			if !bytes.Equal(got, want) {
				t.Fatal("unexpected cleartext")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no authenticated packet")
		}
	}
	send(ping)
	read(ping)
	allowed := b.policy.Load()
	b.policy.Store(&authz.Target{})
	send(ping)
	select {
	case <-b.nic.Inbound:
		t.Fatal("no grant delivered traffic")
	case <-time.After(60 * time.Millisecond):
	}
	b.policy.Store(allowed)
	send(ping)
	read(ping)
	dst.Revoke(srcIP)
	if dst.wg.LookupPeer(a.peer.Binding.PublicKey()) != nil {
		t.Fatal("revoked peer still installed")
	}
	_ = x.Close()
	select {
	case <-copied:
	case <-time.After(time.Second):
		t.Fatal("relay still forwarding")
	}
	if wire.Len() == 0 || bytes.Contains(wire.Bytes(), ping) {
		t.Fatal("expected only ciphertext on relay")
	}
}
