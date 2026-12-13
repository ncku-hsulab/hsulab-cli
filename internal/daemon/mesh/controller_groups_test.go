//go:build connect2

package mesh

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// The receipt and projection checks are exercised by TestMeshGroupPairs.
// Here the directory can advance or withdraw that verified membership.
type groupDirectory struct {
	*crossOwnerDirectory
	pair policystore.MeshPair
}

func (d *groupDirectory) MeshGroupPairs(v *controlv1.MeshView, heads map[string]docs.Head, now time.Time) policystore.MeshPairs {
	if len(v.GroupPairs) == 0 || !now.Before(d.pair.Until) {
		return nil
	}
	heads["group/"+d.pair.ID] = d.pair.Group.Head()
	return policystore.MeshPairs{d.card.Machine: {d.pair}}
}

func (d *groupDirectory) MeshGroupNeighbor(_ *controlv1.MeshNeighbor, _ policystore.MeshPairs, now time.Time) (docs.Card, policy.PinnedKey, authz.Peer, time.Time, error) {
	return d.card, d.pin, authz.Peer{Kind: "shared", DeviceKey: d.pin.ID}, now.Add(10 * time.Minute), nil
}

func TestMeshPairWithdrawal(t *testing.T) {
	machine, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pin, err := machine.PinnedKey()
	if err != nil {
		t.Fatal(err)
	}
	remote, _ := signed(t, "peer")
	now := time.Now()
	local := docs.Enrollment{Owner: "registrar", Kind: "LAB", Name: "server", KeyID: pin.ID, Address: netip.MustParseAddr("10.77.1.4")}
	grant := docs.DefaultGrant("lab-grant", docs.Grantee{Type: "group", ID: "lab"}, docs.Ports{All: true}, now.Add(-time.Minute))
	owner := docs.DefaultGrant("owner", docs.Grantee{Type: "owner-machines"}, docs.Ports{All: true}, now.Add(-time.Minute))
	admin, env := signed(t, docs.Policy{Type: docs.PolicyType, Machine: local.Name, Enrollment: &local, Version: 1, Grants: []docs.Grant{grant, owner}})
	raw, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	d := &groupDirectory{crossOwnerDirectory: &crossOwnerDirectory{
		controllerDirectory: &controllerDirectory{local: local.Name, trust: docs.Trust{Machine: func(string, []byte, policy.PinnedKey) (identity.Authority, error) {
			return identity.Authority{Keys: []policy.PinnedKey{admin}}, nil
		}}},
		pin: remote, card: docs.Card{Type: docs.CardType, Machine: "client", Enrollment: docs.Enrollment{Kind: "LAB", Name: "client", KeyID: remote.ID, Address: netip.MustParseAddr("10.77.1.5")}},
	}}
	c := &Controller{Directory: d, Keys: &keys.MeshKeys{Identity: machine}, Local: func() string { return local.Name }}
	defer c.StartSession(t.Context(), &controllerCarrier{})()
	n := &controlv1.MeshNeighbor{GrantId: grant.ID, Reciprocal: true, PublicKey: remote.Public}
	v := &controlv1.MeshView{Machines: []*controlv1.MeshMachine{{MachineId: local.Name, PublicKey: pin.Public, Policies: [][]byte{raw}}}, Neighbors: []*controlv1.MeshNeighbor{n}}
	// Create a verified group using the ordinary durable signature fixture.
	id := "lab"
	signer, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	key, err := signer.PinnedKey()
	if err != nil {
		t.Fatal(err)
	}
	setGroup := func(group string, until time.Time) {
		t.Helper()
		prev := d.pair.Group.Head()
		doc := docs.Group{Type: docs.GroupType, GroupID: group, Name: "gpu", Version: prev.Version + 1, PrevHash: prev.Hash, Members: []string{local.Name, d.card.Machine}, Signers: []string{key.ID}}
		data, err := jcs.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := policy.SignEd25519(key, signer.Ed25519Private, data)
		if err != nil {
			t.Fatal(err)
		}
		verified, err := docs.VerifyGroup(policy.NewEnvelope(data, sig), identity.Authority{Keys: []policy.PinnedKey{key}}, group, prev)
		if err != nil {
			t.Fatal(err)
		}
		d.pair = policystore.MeshPair{ID: group, Group: verified, Until: until}
	}
	apply := func(want bool) *controllerPeer {
		t.Helper()
		if err := c.ApplyMeshView(v); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		link := c.active.peers[remote.ID]
		if (link != nil) != want || (link != nil && (!link.runtime.valid() || !link.external.reciprocal)) {
			t.Fatal("incorrect group link")
		}
		if c.active.activity.Target().AllowsDialGrant(authz.Peer{Kind: "machine", Owner: local.Owner}, "client", owner.ID, time.Now()) {
			t.Fatal("LAB machine inherited registering user's owner grant")
		}
		return link
	}
	v.GroupPairs = []*controlv1.MeshGroupPair{{}}
	setGroup("different", now.Add(time.Minute))
	apply(false)
	setGroup(id, now.Add(time.Minute))
	first := apply(true)
	d.pair.Until = now.Add(2 * time.Minute)
	if apply(true) != first {
		t.Fatal("receipt refresh replaced the same link")
	}
	setGroup(id, now.Add(2*time.Minute))
	second := apply(true)
	if first == second || first.ctx.Err() == nil {
		t.Fatal("new group revision retained old flows")
	}
	v.GroupPairs = nil
	apply(false)
	if second.ctx.Err() == nil {
		t.Fatal("withdrawn group still active")
	}
	v.GroupPairs = []*controlv1.MeshGroupPair{{}}
	d.pair.Until = time.Now().Add(250 * time.Millisecond)
	timed := apply(true)
	select {
	case <-timed.ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("group link did not expire without a feed event")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil || c.active.peers[remote.ID] != nil || len(c.active.activity.Target().Groups) > 0 {
		t.Fatal("expired permission retained or local network restarted")
	}
}
