//go:build connect2

package mesh

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

// Stub only the Portal identity check. Both controllers still verify their own
// policy, exchange signed transport bindings and use the real invite protocol.
type crossOwnerDirectory struct {
	*controllerDirectory
	card docs.Card
	pin  policy.PinnedKey
	root string
}

func (d *crossOwnerDirectory) MeshNeighbor(n *controlv1.MeshNeighbor, now time.Time) (docs.Card, policy.PinnedKey, authz.Peer, time.Time, error) {
	if n.GetRootKeyId() != d.root || !bytes.Equal(n.GetPublicKey(), d.pin.Public) {
		return docs.Card{}, policy.PinnedKey{}, authz.Peer{}, time.Time{}, errHandshake
	}
	user := d.card.Enrollment.Owner
	p := authz.Peer{Kind: "machine", Owner: user, User: user, DeviceKey: d.pin.ID, ChainRootKeyID: d.root}
	return d.card, d.pin, p, now.Add(10 * time.Minute), nil
}

func TestMeshCrossOwnerController(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	type endpoint struct {
		c    *Controller
		dir  *crossOwnerDirectory
		view *controlv1.MeshView
		card docs.Card
		pin  policy.PinnedKey
		root string
	}
	makeSide := func(id, owner, address string, grants []docs.Grant) endpoint {
		t.Helper()
		machine, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		pin, err := machine.PinnedKey()
		if err != nil {
			t.Fatal(err)
		}
		b := docs.Enrollment{Name: id, Kind: "PERSONAL", Owner: owner, KeyID: pin.ID}
		human, env := signed(t, docs.Policy{Type: docs.PolicyType, Machine: id, Version: 1, Enrollment: &b, Grants: grants})
		wire, err := env.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		trust := docs.Trust{Machine: func(name string, _ []byte, key policy.PinnedKey) (identity.Authority, error) {
			if name != id || key.ID != pin.ID {
				return identity.Authority{}, errHandshake
			}
			return identity.Authority{Keys: []policy.PinnedKey{human}}, nil
		}}
		d := &crossOwnerDirectory{controllerDirectory: &controllerDirectory{local: id, trust: trust}}
		return endpoint{
			c:   &Controller{Keys: &keys.MeshKeys{Identity: machine}, Directory: d, Local: func() string { return id }},
			dir: d, pin: pin, root: human.ID,
			card: docs.Card{Type: docs.CardType, Machine: id, Enrollment: b},
			view: &controlv1.MeshView{Machines: []*controlv1.MeshMachine{{MachineId: id, Address: address, PublicKey: pin.Public, Policies: [][]byte{wire}}}},
		}
	}
	src := makeSide("workstation", "alice", "10.77.5.1", []docs.Grant{})
	grant := docs.DefaultGrant("share", docs.Grantee{Type: "user", ID: "alice", ChainRootKeyID: src.root},
		docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 8080, To: 8080}}}, time.Now().Add(-time.Minute))
	dst := makeSide("server", "bob", "10.77.5.2", []docs.Grant{grant})
	link := func(side, remote endpoint, dial bool) {
		side.dir.card, side.dir.pin, side.dir.root = remote.card, remote.pin, remote.root
		side.view.Neighbors = []*controlv1.MeshNeighbor{{Address: remote.view.Machines[0].Address, GrantId: grant.ID, Dial: dial, PublicKey: remote.pin.Public, RootKeyId: remote.root}}
	}
	link(src, dst, true)
	link(dst, src, false)
	in := &controllerCarrier{}
	out := &controllerCarrier{sourceKey: src.pin.ID, grant: grant.ID, target: dst.c, completed: make(chan error, 8)}
	defer dst.c.StartSession(ctx, in)()
	defer src.c.StartSession(ctx, out)()
	apply := func(side endpoint, view *controlv1.MeshView, wantPeer bool) *Userspace {
		t.Helper()
		if err := side.c.ApplyMeshView(view); err != nil {
			t.Fatal(err)
		}
		side.c.mu.Lock()
		defer side.c.mu.Unlock()
		g := side.c.active
		if g == nil || len(g.snapshot.Machines) != 1 || g.snapshot.Machines[side.c.Local()].Pin.ID != side.pin.ID {
			t.Fatal("expected only the signed local policy")
		}
		p := g.peers[side.dir.pin.ID]
		if (p != nil) != wantPeer || p != nil && (!p.runtime.CrossOwner || p.external == nil) {
			t.Fatalf("unexpected neighbor admission for %s", side.c.Local())
		}
		return g.stack
	}
	// The destination must match the hinted grant against its own signed
	// authorization. The source must not dial an unauthenticated hint.
	bad := proto.CloneOf(dst.view)
	bad.Neighbors[0].GrantId = "not-shared"
	apply(dst, bad, false)
	bad = proto.CloneOf(src.view)
	bad.Neighbors[0].RootKeyId = src.root
	apply(src, bad, false)
	right := apply(dst, dst.view, true)
	left := apply(src, src.view, true)
	for !left.connected(right.local) || !right.connected(left.local) {
		select {
		case err := <-out.completed:
			t.Fatalf("cross-owner handshake ended early: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	src.c.mu.Lock()
	origin := src.c.active
	src.c.mu.Unlock()
	dst.c.mu.Lock()
	receiver := dst.c.active
	dst.c.mu.Unlock()
	if origin.lookupDNS("server") != right.local || receiver.lookupDNS("workstation").IsValid() {
		t.Fatal("invalid directional DNS visibility")
	}
	if origin.lookupDNS("workstation") != left.local || receiver.lookupDNS("server") != right.local {
		t.Fatal("a machine does not resolve its own name")
	}
	listener, err := right.ListenTCP(8080)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const address = "server.hsulab.internal:8080"
	client, err := src.c.DialContext(ctx, "tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	deadline, _ := ctx.Deadline()
	_ = client.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)
	if _, err := io.WriteString(client, "hello"); err != nil {
		t.Fatal(err)
	}
	var buf [5]byte
	if _, err := io.ReadFull(server, buf[:]); err != nil || string(buf[:]) != "hello" {
		t.Fatal("cross-owner TCP request failed", err)
	}
	apply(src, proto.CloneOf(src.view), true)
	apply(dst, proto.CloneOf(dst.view), true)
	if _, err := io.WriteString(server, "reply"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, buf[:]); err != nil || string(buf[:]) != "reply" {
		t.Fatal("return flow lost on proof refresh", err)
	}
	if out.opened.Load() != 1 || in.opened.Load() != 0 {
		t.Fatal("a refresh redialed or the receiver initiated a stream")
	}
	if _, _, _, err := dst.c.dialTarget("tcp", "workstation:8080"); err == nil {
		t.Fatal("one-way authorization permitted a reverse dial")
	}
	// The server moves the destination. Nobody signs again: until the
	// destination vouches for the new address itself, it must not connect.
	const moved = "10.77.201.9"
	src.view.Neighbors[0].Address = moved
	apply(src, src.view, true)
	for left.connected(right.local) && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	select {
	case err := <-out.completed:
		if err == nil {
			t.Fatal("accepted an address the machine had not signed")
		}
	case <-ctx.Done():
		t.Fatal("the old address stayed connected")
	}
	if origin.lookupDNS("server").IsValid() {
		t.Fatal("resolved an address the machine had not signed")
	}
	dst.view.Machines[0].Address = moved
	right = apply(dst, dst.view, true)
	if right.local.String() != moved {
		t.Fatalf("machine kept its old address %s", right.local)
	}
	for !left.connected(right.local) || !right.connected(left.local) {
		if ctx.Err() != nil {
			t.Fatal("a moved machine did not reconnect")
		}
		time.Sleep(time.Millisecond)
	}
	if origin.lookupDNS("server") != right.local {
		t.Fatal("the name does not follow the new address")
	}
	start := time.Now()
	dst.dir.revoked.Store(true)
	dst.c.Recheck()
	for (left.connected(right.local) || right.connected(left.local)) && time.Since(start) < time.Second {
		time.Sleep(time.Millisecond)
	}
	if time.Since(start) >= time.Second || left.connected(right.local) || right.connected(left.local) {
		t.Fatal("cross-owner revocation did not disconnect both peers within a second")
	}
	if origin.lookupDNS("server").IsValid() {
		t.Fatal("withdrawn peer still resolved")
	}
	if conn, err := src.c.DialContext(ctx, "tcp", address); err == nil {
		_ = conn.Close()
		t.Fatal("revoked neighbor remained reachable")
	}
}
