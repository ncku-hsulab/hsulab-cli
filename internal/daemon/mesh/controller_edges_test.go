//go:build connect2

package mesh

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

type edgeTestDirectory struct {
	*controllerDirectory
	pin  policy.PinnedKey
	kind string
}

func (d *edgeTestDirectory) MeshEdge(e *controlv1.MeshEdge, now time.Time) (policy.PinnedKey, time.Time, error) {
	if e.Kind != d.kind || string(e.SignerProof) != "verified" {
		return policy.PinnedKey{}, time.Time{}, errHandshake
	}
	return d.pin, now.Add(10 * time.Minute), nil
}

// Stub Portal identity only. A service sends its signed transport key on
// a MESH stream and makes a real TCP connection through WireGuard.
func TestMeshGatewayController(t *testing.T) {
	t.Run("gateway", func(t *testing.T) { testEdgeController(t, "gateway", 8080) })
	t.Run("web-terminal", func(t *testing.T) { testEdgeController(t, "web-terminal", 22) })
}

func testEdgeController(t *testing.T, kind string, port uint16) {
	t.Helper()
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
	b := docs.Enrollment{Name: "server", Kind: "PERSONAL", Owner: "alice", KeyID: pin.ID}
	lease := netip.MustParseAddr("10.77.5.3")
	grant := docs.DefaultGrant(kind+"-access", docs.Grantee{Type: kind}, docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: port, To: port}}}, now.Add(-time.Minute))
	human, env := signed(t, docs.Policy{Type: docs.PolicyType, Machine: b.Name, Version: 1, Enrollment: &b, Grants: []docs.Grant{grant}})
	wire, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	trust := docs.Trust{Machine: func(string, []byte, policy.PinnedKey) (identity.Authority, error) {
		return identity.Authority{Keys: []policy.PinnedKey{human}}, nil
	}}
	service, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	edgeKeys := &keys.MeshKeys{Identity: service}
	edgePin, err := service.PinnedKey()
	if err != nil {
		t.Fatal(err)
	}
	ip := protocol.EdgeIP(kind)
	dir := &edgeTestDirectory{&controllerDirectory{local: b.Name, trust: trust}, edgePin, kind}
	c := &Controller{Directory: dir, Local: func() string { return b.Name }, Keys: &keys.MeshKeys{Identity: machine}, Direct: true}
	defer c.StartSession(ctx, &controllerCarrier{})()
	view := &controlv1.MeshView{Machines: []*controlv1.MeshMachine{{MachineId: b.Name, Address: lease.String(), PublicKey: pin.Public, Policies: [][]byte{wire}}}, Edges: []*controlv1.MeshEdge{{Kind: kind, SignerProof: []byte("invalid")}}}
	if err = c.ApplyMeshView(view); err != nil || len(c.active.peers) != 0 {
		t.Fatalf("invalid proof: %v", err)
	}
	view.Edges[0].SignerProof = []byte("verified")
	if err = c.ApplyMeshView(view); err != nil {
		t.Fatal(err)
	}
	carrier := &controllerCarrier{target: c, sourceKey: edgePin.ID, grant: grant.ID, completed: make(chan error, 1)}
	deadline, _ := ctx.Deadline()
	target := Enrollment{Machine: b.Name, Pin: pin, IP: lease}
	for _, bad := range []struct {
		kind, grant string
		ports       []uint16
	}{
		{"gateway", "", []uint16{8080}},
		{"gateway", grant.ID, nil},
		{"gateway", grant.ID, []uint16{0}},
		{"gateway", grant.ID, []uint16{22}},
		{"web-terminal", grant.ID, []uint16{8080}},
		{"machine", grant.ID, []uint16{8080}},
	} {
		if u, e := OpenEdgeClient(ctx, carrier, edgeKeys, bad.kind, target, bad.grant, bad.ports); e == nil {
			_ = u.Close()
			t.Fatal("invalid scope accepted")
		}
	}
	if carrier.opened.Load() != 0 {
		t.Fatal("invalid scope opened a stream")
	}
	ports := []uint16{port}
	dest := netip.AddrPortFrom(lease, port).String()
	u, err := OpenEdgeClient(ctx, carrier, edgeKeys, kind, target, grant.ID, ports)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	ports[0] = 8081
	for _, bad := range []struct{ network, dst string }{
		{"tcp", lease.String() + ":8081"},
		{"tcp", "10.77.5.4:8080"},
		{"tcp", "server:8080"},
		{"udp", dest},
	} {
		if conn, e := u.DialContext(ctx, bad.network, bad.dst); e == nil {
			_ = conn.Close()
			t.Fatal("destination outside service route reached")
		}
	}
	if _, _, err = edgeKeys.Binding("ordinary", edgePin.ID, ip, now); err == nil {
		t.Fatal("service key reused as machine")
	}
	otherKind := "web-terminal"
	if kind == "web-terminal" {
		otherKind = "gateway"
	}
	if _, _, err = edgeKeys.EdgeBinding(otherKind, now); err == nil {
		t.Fatal("service key reused by another service")
	}
	var ln net.Listener
	if kind == "web-terminal" {
		ln, err = c.active.stack.ListenOverlaySSH()
	} else {
		ln, err = c.active.stack.ListenTCP(port)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := u.DialContext(ctx, "tcp", dest)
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
	c.SetTrafficWatch(true)
	rows := c.MeshTraffic()
	if len(rows) != 1 || rows[0].PeerId != kind || rows[0].Path != "relay" || rows[0].RxBytes <= 3 || rows[0].TxBytes == 0 {
		t.Fatalf("missing encrypted edge traffic: %+v", rows)
	}
	view.Edges = nil
	if err = c.ApplyMeshView(view); err != nil || c.active.stack.connected(ip) {
		t.Fatalf("withdrawal: %v", err)
	}
	select {
	case <-u.Done():
		if len(c.MeshTraffic()) != 0 {
			t.Fatal("edge telemetry survived withdrawal")
		}
	case <-ctx.Done():
		t.Fatal("service remained open after withdrawal")
	}
	if _, err = client.Read(buf); err == nil {
		t.Fatal("pending connection survived withdrawal")
	}
	if _, err = u.DialContext(ctx, "tcp", dest); err == nil {
		t.Fatal("service redialed after withdrawal")
	}
}
