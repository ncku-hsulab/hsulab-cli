//go:build connect2

package mesh

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

func TestGenerationDialSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, shutdown := context.WithCancel(t.Context())
		defer shutdown()
		g := &generation{handshakes: make(chan struct{}, maxDialHandshakes)}
		complete := make(chan struct{})
		var started, established atomic.Int32
		dial := func(ready func()) {
			started.Add(1)
			select {
			case <-ctx.Done():
				return
			case <-complete:
				ready()
				established.Add(1)
				<-ctx.Done()
			}
		}
		for range 16 {
			go g.dialPeer(ctx, dial)
		}
		synctest.Wait()
		peer, revoke := context.WithCancel(ctx)
		go g.dialPeer(peer, func(func()) { t.Error("revoked peer dialed") })
		synctest.Wait()
		revoke()
		synctest.Wait()
		for range 2 {
			go g.dialPeer(ctx, dial)
		}
		synctest.Wait()
		if started.Load() != 16 {
			t.Fatal("handshake limit not respected")
		}
		complete <- struct{}{}
		synctest.Wait()
		if established.Load() != 1 || started.Load() != 17 {
			t.Fatal("established link held a handshake slot")
		}
		shutdown()
		synctest.Wait()
		if len(g.handshakes) != 0 || started.Load() != 17 {
			t.Fatal("shutdown leaked a slot or started a queued dial")
		}
	})
}

type controllerDirectory struct {
	local      string
	trust      docs.Trust
	revoked    atomic.Bool
	revokedKey atomic.Pointer[string]
}

func (d *controllerDirectory) MeshSnapshot(v *controlv1.MeshView, heads map[string]docs.Head) (docs.Snapshot, map[string]authz.Peer, error) {
	snapshot, err := docs.VerifyView(v, d.local, d.trust, heads)
	facts := map[string]authz.Peer{}
	for id, m := range snapshot.Machines {
		facts[id] = authz.Peer{Kind: "machine", Owner: m.Policy.Enrollment().Owner, DeviceKey: m.Pin.ID}
	}
	return snapshot, facts, err
}

func (d *controllerDirectory) MeshRevocations() map[string]bool {
	r := map[string]bool{}
	if d.revoked.Load() {
		r["share"] = true
	}
	if key := d.revokedKey.Load(); key != nil {
		r[*key] = true
	}
	return r
}

type controllerCarrier struct {
	transport.Session
	sourceKey string
	grant     string
	target    *Controller
	opened    atomic.Int32
	completed chan error
}

func (s *controllerCarrier) OpenStream(ctx context.Context) (transport.Stream, error) {
	s.opened.Add(1)
	if s.target == nil {
		return nil, errors.New("unexpected reverse dial")
	}
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		h, err := clientstream.ReadHeader(b)
		if err != nil || h.GetTargetMachineId() != s.target.Local() || h.GetGrantId() != s.grant {
			s.completed <- errors.New("wrong mesh request")
			return
		}
		h.TargetMachineId = ""
		h.Requester = &controlv1.Requester{DeviceKeyId: s.sourceKey}
		s.completed <- s.target.ServeMesh(ctx, handshakePipe{b}, h, nil)
	}()
	return handshakePipe{a}, nil
}

func TestMeshControllerOneWay(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	view := &controlv1.MeshView{}
	signers := map[string]policy.PinnedKey{}
	pins := map[string]string{}
	trust := docs.Trust{Machine: func(id string, _ []byte, key policy.PinnedKey) (identity.Authority, error) {
		if pins[id] != key.ID {
			return identity.Authority{}, errHandshake
		}
		return identity.Authority{Keys: []policy.PinnedKey{signers[id]}}, nil
	}}
	makeController := func(id, ip string, grants []docs.Grant) *Controller {
		t.Helper()
		machine, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		pin, err := machine.PinnedKey()
		if err != nil {
			t.Fatal(err)
		}
		human, env := signed(t, docs.Policy{
			Type: docs.PolicyType, Machine: id, Version: 1, Grants: grants,
			Enrollment: &docs.Enrollment{Name: id, Kind: "PERSONAL", Owner: "owner", Address: netip.MustParseAddr(ip), KeyID: pin.ID},
		})
		signers[id], pins[id] = human, pin.ID
		wire, err := env.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		view.Machines = append(view.Machines, &controlv1.MeshMachine{MachineId: id, PublicKey: pin.Public, Policies: [][]byte{wire}})
		return &Controller{Keys: &keys.MeshKeys{Identity: machine}, Directory: &controllerDirectory{local: id, trust: trust}, Local: func() string { return id }}
	}

	// Use a lexically later initiator to exercise asymmetric dial selection.
	src := makeController("workstation", "10.77.4.1", []docs.Grant{})
	other := makeController("other", "10.77.4.3", []docs.Grant{})
	grant := func(name, device string) docs.Grant {
		g := docs.DefaultGrant(name, docs.Grantee{Type: "owner-machines"}, docs.Ports{}, time.Now().Add(-time.Minute))
		g.DeviceKey = pins[device]
		return g
	}
	dst := makeController("server", "10.77.4.2", []docs.Grant{grant("share", src.Local()), grant("retain", other.Local())})
	keep := &controllerCarrier{grant: "retain", sourceKey: pins[other.Local()], target: dst, completed: make(chan error, 2)}
	out := &controllerCarrier{grant: "share", sourceKey: pins[src.Local()], target: dst, completed: make(chan error, 2)}
	in := &controllerCarrier{}
	defer dst.StartSession(ctx, in)()
	defer src.StartSession(ctx, out)()
	defer other.StartSession(ctx, keep)()
	if err := dst.ApplyMeshView(view); err != nil {
		t.Fatal(err)
	}
	if err := src.ApplyMeshView(view); err != nil {
		t.Fatal(err)
	}
	if err := other.ApplyMeshView(view); err != nil {
		t.Fatal(err)
	}
	stack := func(c *Controller) *Userspace {
		t.Helper()
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.active == nil {
			t.Fatal("missing active network")
		}
		return c.active.stack
	}
	left, right, third := stack(src), stack(dst), stack(other)
	for !left.connected(right.local) || !right.connected(left.local) || !third.connected(right.local) || !right.connected(third.local) {
		select {
		case err := <-keep.completed:
			t.Fatalf("second connection ended: %v", err)
		case err := <-out.completed:
			t.Fatalf("mesh ended before ready: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	listener, err := right.ListenTCP(8080)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	addr := netip.AddrPortFrom(right.local, 8080).String()
	if _, err := src.DialContext(ctx, "tcp", "outside.invalid:80"); err == nil {
		t.Fatal("external name resolved")
	}
	client, err := src.DialContext(ctx, "tcp", "server.hsulab.internal:8080")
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
	transfer := func(from, to net.Conn, data string) {
		t.Helper()
		if _, err := io.WriteString(from, data); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(data))
		if _, err := io.ReadFull(to, buf); err != nil || string(buf) != data {
			t.Fatalf("mesh TCP: %v", err)
		}
	}
	survivor, err := other.DialContext(ctx, "tcp", "server:8080")
	if err != nil {
		t.Fatal(err)
	}
	defer survivor.Close()
	kept, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()
	_ = survivor.SetDeadline(deadline)
	_ = kept.SetDeadline(deadline)
	transfer(survivor, kept, "before")
	transfer(client, server, "request")
	for _, c := range []*Controller{src, dst} {
		if err := c.ApplyMeshView(proto.CloneOf(view)); err != nil {
			t.Fatal(err)
		}
	}
	if stack(src) != left || stack(dst) != right || out.opened.Load() != 1 || in.opened.Load() != 0 {
		t.Fatal("duplicate view restarted a network or opened a reverse session")
	}
	transfer(server, client, "reply")

	start := time.Now()
	dst.Directory.(*controllerDirectory).revoked.Store(true)
	dst.Recheck()
	for left.connected(right.local) && time.Since(start) < time.Second {
		time.Sleep(time.Millisecond)
	}
	if time.Since(start) >= time.Second || left.connected(right.local) || stack(dst).connected(left.local) {
		t.Fatal("revocation did not disconnect the peer within one second")
	}
	if conn, err := src.DialContext(ctx, "tcp", addr); err == nil {
		_ = conn.Close()
		t.Fatal("revoked peer still dialable")
	}

	if stack(dst) != right || keep.opened.Load() != 1 {
		t.Fatal("unrelated grant revocation restarted another connection")
	}
	transfer(kept, survivor, "still open")
	// The remote key can disappear before the scoped view catches up.
	lost := pins[src.Local()]
	dst.Directory.(*controllerDirectory).revokedKey.Store(&lost)
	dst.Recheck()
	updated := proto.CloneOf(view)
	updated.Machines = updated.Machines[1:]
	if err := dst.ApplyMeshView(updated); err != nil {
		t.Fatal(err)
	}
	if stack(dst) != right || keep.opened.Load() != 1 {
		t.Fatal("peer withdrawal restarted another connection")
	}
	transfer(survivor, kept, "after")
	invalid := proto.CloneOf(view)
	invalid.Machines[0].Policies[0] = []byte("invalid")
	if err := src.ApplyMeshView(invalid); err == nil {
		t.Fatal("accepted invalid replacement")
	}
	src.Recheck()
	select {
	case <-left.Done():
	default:
		t.Fatal("old generation survived invalid view")
	}
	src.mu.Lock()
	active := src.active
	src.mu.Unlock()
	if active != nil {
		t.Fatal("invalid view reactivated on recheck")
	}
}
