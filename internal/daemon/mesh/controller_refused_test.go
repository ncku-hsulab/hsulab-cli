//go:build connect2

package mesh

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

// logBuffer collects the log of the test and of the link goroutines.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// One machine that does not verify is closed and logged once. The links to the others stay, and nobody else's machine
// takes its name, address or key.
func TestMeshControllerLeavesOutOneMachine(t *testing.T) {
	var logged logBuffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(previous)

	view := &controlv1.MeshView{}
	signers, pins := map[string]policy.PinnedKey{}, map[string]policy.PinnedKey{}
	refusal := map[string]error{}
	var identityKey *keys.Identity
	add := func(id, ip string) {
		t.Helper()
		machine, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		if identityKey == nil {
			identityKey = machine
		}
		pin, err := machine.PinnedKey()
		if err != nil {
			t.Fatal(err)
		}
		grant := docs.DefaultGrant("own", docs.Grantee{Type: "owner-machines"}, docs.Ports{All: true}, time.Now().Add(-time.Minute))
		human, env := signed(t, docs.Policy{
			Type: docs.PolicyType, Machine: id, Version: 1, Grants: []docs.Grant{grant},
			Enrollment: &docs.Enrollment{Name: id, Kind: "PERSONAL", Owner: "owner", KeyID: pin.ID},
		})
		wire, err := env.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		signers[id], pins[id] = human, pin
		view.Machines = append(view.Machines, &controlv1.MeshMachine{MachineId: id, Address: ip, PublicKey: pin.Public, Policies: [][]byte{wire}})
	}
	add("a", "10.77.6.1")
	add("b", "10.77.6.2")
	add("c", "10.77.6.3")
	trust := docs.Trust{Machine: func(id string, _ []byte, _ policy.PinnedKey) (identity.Authority, error) {
		return identity.Authority{Keys: []policy.PinnedKey{signers[id]}}, refusal[id]
	}}
	// The key of another person's machine.
	stranger, _ := signed(t, map[string]string{})
	dir := &crossOwnerDirectory{controllerDirectory: &controllerDirectory{local: "a", trust: trust}, pin: stranger, root: "root"}
	c := &Controller{Keys: &keys.MeshKeys{Identity: identityKey}, Directory: dir, Local: func() string { return "a" }}
	defer c.StartSession(t.Context(), &controllerCarrier{})()
	apply := func() *generation {
		t.Helper()
		if err := c.ApplyMeshView(proto.CloneOf(view)); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.active
	}
	peer := func(g *generation, key string) *controllerPeer {
		c.mu.Lock()
		defer c.mu.Unlock()
		return g.peers[key]
	}
	count := func() int { return strings.Count(logged.String(), "mesh machine left out") }

	g := apply()
	b := peer(g, pins["b"].ID)
	if b == nil || peer(g, pins["c"].ID) == nil || count() != 0 {
		t.Fatal("fixture", logged.String())
	}

	refusal["c"] = &policy.Error{Code: policy.CodeSignerRevoked, Detail: "detail-of-the-document"}
	for range 3 {
		if apply() != g || peer(g, pins["b"].ID) != b || b.ctx.Err() != nil {
			t.Fatal("a machine that stays valid was restarted")
		}
	}
	if peer(g, pins["c"].ID) != nil || g.lookupDNS("c").IsValid() {
		t.Fatal("the machine that does not verify is still connected")
	}
	if out := logged.String(); count() != 1 || !strings.Contains(out, "machine=c code=signer_revoked") || strings.Contains(out, "detail-of") {
		t.Fatal("expected one line with the code only", out)
	}
	refusal["c"] = errHandshake
	apply()
	if count() != 2 || !strings.Contains(logged.String(), "machine=c code=machine_not_verified") {
		t.Fatal("a new reason was not logged", logged.String())
	}

	neighbor := func(id, name, ip string) bool {
		t.Helper()
		dir.card = docs.Card{Type: docs.CardType, Machine: id, Enrollment: docs.Enrollment{Name: name, Kind: "PERSONAL", Owner: "other", KeyID: stranger.ID}}
		view.Neighbors = []*controlv1.MeshNeighbor{{Address: ip, GrantId: "share", Dial: true, PublicKey: stranger.Public, RootKeyId: "root"}}
		return peer(apply(), stranger.ID) != nil
	}
	if neighbor("d", "c", "10.77.6.4") || neighbor("c", "d", "10.77.6.4") || neighbor("d", "d", "10.77.6.3") {
		t.Fatal("another person's machine took the place of the one left out")
	}
	if !neighbor("d", "d", "10.77.6.4") {
		t.Fatal("an unrelated neighbor was refused")
	}

	view.Neighbors = nil
	delete(refusal, "c")
	if apply() != g || peer(g, pins["c"].ID) == nil || peer(g, pins["b"].ID) != b {
		t.Fatal("the machine did not come back, or the others were restarted")
	}
	refusal["c"] = errHandshake
	apply()
	if count() != 3 {
		t.Fatal("a machine left out anew was not logged")
	}
	refusal["a"] = errHandshake
	if err := c.ApplyMeshView(proto.CloneOf(view)); err == nil {
		t.Fatal("this machine's own fault did not refuse the view")
	}
}
