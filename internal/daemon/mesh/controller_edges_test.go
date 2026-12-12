//go:build connect2

package mesh

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

type edgeTestDirectory struct {
	*controllerDirectory
	pin policy.PinnedKey
}

func (d *edgeTestDirectory) MeshEdge(e *controlv1.MeshEdge, now time.Time) (policy.PinnedKey, time.Time, error) {
	if e.Kind != "gateway" || string(e.SignerProof) != "verified" {
		return policy.PinnedKey{}, time.Time{}, errHandshake
	}
	return d.pin, now.Add(10 * time.Minute), nil
}

// Stub Portal identity only. A service sends its signed transport key on
// a MESH stream and makes a real TCP connection through WireGuard.
func TestMeshGatewayController(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	machine, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pin, err := machine.PinnedKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	b := docs.Enrollment{Name: "server", Kind: "PERSONAL", Owner: "alice", Address: netip.MustParseAddr("10.77.5.3"), KeyID: pin.ID}
	grant := docs.DefaultGrant("gateway-http", docs.Grantee{Type: "gateway"}, docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 8080, To: 8080}}}, now.Add(-time.Minute))
	human, env := signed(t, docs.Policy{Type: docs.PolicyType, Machine: b.Name, Version: 1, Enrollment: &b, Grants: []docs.Grant{grant}})
	wire, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	trust := docs.Trust{Machine: func(string, []byte, policy.PinnedKey) (identity.Authority, error) {
		return identity.Authority{Keys: []policy.PinnedKey{human}}, nil
	}}
	sk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ip := protocol.EdgeIP("gateway")
	edgePin, doc := signed(t, protocol.Key{Type: protocol.KeyType, Node: "gateway", IP: ip, PublicKey: policy.EncodeBase64URL(sk.PublicKey().Bytes()), IssuedAt: policy.NewTimestamp(now), ExpiresAt: policy.NewTimestamp(now.Add(time.Hour))})
	local, err := protocol.VerifyEdgeKey(doc, edgePin, "gateway", now)
	if err != nil {
		t.Fatal(err)
	}
	dir := &edgeTestDirectory{&controllerDirectory{local: b.Name, trust: trust}, edgePin}
	c := &Controller{Directory: dir, Local: func() string { return b.Name }, Keys: &keys.MeshKeys{Identity: machine}, Direct: true}
	defer c.StartSession(ctx, &controllerCarrier{})()
	view := &controlv1.MeshView{Machines: []*controlv1.MeshMachine{{MachineId: b.Name, PublicKey: pin.Public, Policies: [][]byte{wire}}}, Edges: []*controlv1.MeshEdge{{Kind: "gateway", SignerProof: []byte("invalid")}}}
	if err = c.ApplyMeshView(view); err != nil || len(c.active.peers) != 0 {
		t.Fatalf("invalid proof: %v", err)
	}
	view.Edges[0].SignerProof = []byte("verified")
	if err = c.ApplyMeshView(view); err != nil {
		t.Fatal(err)
	}
	carrier := &controllerCarrier{target: c, sourceKey: edgePin.ID, grant: grant.ID, completed: make(chan error, 1)}
	st, err := carrier.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	deadline, _ := ctx.Deadline()
	if err = st.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err = clientstream.WriteHeader(st, &controlv1.StreamHeader{Kind: controlv1.StreamHeader_KIND_MESH, TargetMachineId: b.Name, GrantId: grant.ID}); err != nil {
		t.Fatal(err)
	}
	raw, err := doc.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if err = protocol.WriteDatagram(st, raw); err != nil {
		t.Fatal(err)
	}
	reply, err := protocol.ReadDatagram(st, make([]byte, 65535))
	if err != nil {
		t.Fatal(err)
	}
	response, err := policy.DecodeEnvelope(reply)
	if err != nil {
		t.Fatal(err)
	}
	remote, err := protocol.VerifyKey(response, pin, b.Name, b.Address, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signer, empty := signed(t, docs.Policy{Type: docs.PolicyType, Machine: "gateway", Version: 1, Grants: []docs.Grant{}})
	verified, err := docs.VerifyPolicy(empty, identity.Authority{Keys: []policy.PinnedKey{signer}}, "gateway", docs.Head{})
	if err != nil {
		t.Fatal(err)
	}
	activity, err := OpenActivity("", "gateway", func() authz.Target { return authz.NewTarget(verified, "") })
	if err != nil {
		t.Fatal(err)
	}
	defer activity.Close()
	u, err := OpenUserspace(local, PeerStream{Peer: authz.Peer{Binding: remote, Kind: "machine"}, Stream: st}, sk, activity)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	ln, err := c.active.stack.ListenTCP(8080)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := u.DialContext(ctx, "tcp", b.Address.String()+":8080")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = server.SetReadDeadline(deadline)
	if _, err = client.Write([]byte("GET")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 3)
	if _, err = io.ReadFull(server, buf); err != nil || string(buf) != "GET" {
		t.Fatalf("delivery: %v", err)
	}
	view.Edges = nil
	if err = c.ApplyMeshView(view); err != nil || c.active.stack.connected(ip) {
		t.Fatalf("withdrawal: %v", err)
	}
}
