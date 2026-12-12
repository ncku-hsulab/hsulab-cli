//go:build connect2

package mesh

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

type edgeControlPipe struct {
	transport.Session
	conn net.Conn
}

func (p edgeControlPipe) OpenStream(context.Context) (transport.Stream, error) {
	return handshakePipe{p.conn}, nil
}

func TestMeshEdgeSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pin, err := id.PinnedKey()
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer b.Close()
	until, _ := ctx.Deadline()
	_ = b.SetDeadline(until)
	e := &EdgeSession{session: edgeControlPipe{conn: a}, kind: "gateway", verify: func(n *controlv1.MeshNeighbor, now time.Time) (Enrollment, time.Time, error) {
		return Enrollment{"test", pin, netip.MustParseAddr("10.77.5.3")}, now.Add(time.Minute), nil
	}}
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	first, err := core.ReadFrame(b)
	if err != nil || first.GetHello().GetKind() != controlv1.ClientKind_CLIENT_KIND_GATEWAY || first.GetHello().GetMachineId() != "" {
		t.Fatal("incorrect service hello", err)
	}
	send := func(v *controlv1.Envelope) {
		t.Helper()
		if err := core.WriteFrame(b, v); err != nil {
			t.Fatal(err)
		}
	}
	send(&controlv1.Envelope{Body: &controlv1.Envelope_Welcome{Welcome: &controlv1.Welcome{ProtoVersion: 1}}})
	apply := func(v *controlv1.MeshView) {
		t.Helper()
		send(&controlv1.Envelope{Body: &controlv1.Envelope_MeshView{MeshView: v}})
		send(&controlv1.Envelope{Body: &controlv1.Envelope_Ping{Ping: &controlv1.Ping{Nonce: 5}}})
		reply, err := core.ReadFrame(b)
		if err != nil || reply.GetPong().GetNonce() != 5 {
			t.Fatal("missing pong", err)
		}
	}
	view := &controlv1.MeshView{Neighbors: []*controlv1.MeshNeighbor{{MachineId: "test", GrantId: "grant", Dial: true, Routes: []*controlv1.MeshRoute{{RouteId: "route", Service: "app", Port: 8080}}}}}
	apply(view)
	d := e.target("test")
	if d == nil {
		t.Fatal("missing target")
	}
	apply(view)
	if e.target("test") != d || d.ctx.Err() != nil {
		t.Fatal("unchanged view dropped session")
	}
	if _, err = e.DialGateway(ctx, "other", "test", "app", 8080); err == nil {
		t.Fatal("route swap accepted")
	}
	if _, err = e.DialTerminal(ctx, "test", pin.ID); err == nil {
		t.Fatal("wrong role accepted")
	}
	apply(&controlv1.MeshView{})
	if d.ctx.Err() == nil || e.target("test") != nil {
		t.Fatal("withdrawal ignored")
	}
	send(&controlv1.Envelope{Body: &controlv1.Envelope_MeshView{MeshView: &controlv1.MeshView{Machines: []*controlv1.MeshMachine{{MachineId: "target"}}}}})
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("private directory accepted")
		}
	case <-ctx.Done():
		t.Fatal("unexpected timeout")
	}
}
