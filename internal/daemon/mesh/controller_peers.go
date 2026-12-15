//go:build connect2

package mesh

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// The local revocation feed can precede the next scoped view. Drop only
// explicitly revoked remote device keys before re-verifying every retained
// signed chain. Never remove the local entry or advance an omitted head.
func withoutRevokedPeers(v *controlv1.MeshView, local string, revoked map[string]bool) *controlv1.MeshView {
	if len(revoked) == 0 || v == nil {
		return v
	}
	out := &controlv1.MeshView{Groups: v.GetGroups()}
	for _, m := range v.GetMachines() {
		if m.GetMachineId() != local && revoked[policy.KeyIDFor(m.GetPublicKey())] {
			continue
		}
		out.Machines = append(out.Machines, m)
	}
	return out
}

type controllerPeer struct {
	groups   []docs.VerifiedGroup
	external *neighbor
	timer    *time.Timer
	ctx      context.Context
	stop     context.CancelFunc
	wg       sync.WaitGroup
	runtime  *Runtime
	dial     bool
}

func meshTarget(m docs.Member, groups []docs.VerifiedGroup, revoked map[string]bool) authz.Target {
	enrollment := m.Policy.Enrollment()
	owner := enrollment.Owner
	if enrollment.Kind == policystore.KindLabMachine {
		owner = ""
	}
	t := authz.NewTarget(m.Policy, owner)
	t.Groups, t.Revoked = groups, revoked
	return t
}

// Use all unrevoked grants for invalidation, including secondary permissions
// that need not be the chosen transport grant. Device-bound changes cannot
// affect a different device. Only authz.Target decides actual access.
func relevantGrants(m docs.Member, device string, revoked map[string]bool) []docs.Grant {
	return slices.DeleteFunc(m.Policy.Grants(), func(g docs.Grant) bool { return revoked[g.ID] || (g.DeviceKey != "" && g.DeviceKey != device) })
}

// reconcile runs with c.mu held. Cancel affected streams first, then wait
// for their WireGuard peers, return flows and routes to be removed before
// making replacement policies available. Other peers retain the same TUN.
func (c *Controller) reconcile(g *generation, local Enrollment, snap docs.Snapshot, facts map[string]authz.Peer, revoked map[string]bool, pairs policystore.MeshPairs) {
	id := local.Machine
	target := meshTarget(snap.Machines[id], snap.Groups, revoked)
	incoming := target
	incoming.Activity = g.activity.Target().Activity
	now := time.Now()
	sameRevocations := maps.Equal(g.revoked, revoked)
	samePermissions := func(machine, device string) bool {
		before, after := g.snapshot.Machines[machine], snap.Machines[machine]
		if before.Address != after.Address {
			return false
		}
		if sameRevocations && before.Policy.Head() == after.Policy.Head() {
			return true
		}
		return before.Policy.Enrollment() == after.Policy.Enrollment() && reflect.DeepEqual(relevantGrants(before, device, g.revoked), relevantGrants(after, device, revoked))
	}
	want := make(map[string]*controllerPeer, len(g.peers))
	for other, member := range snap.Machines {
		key := member.Pin.ID
		if other == id || revoked[key] {
			continue
		}
		peer := facts[other]
		remote := Enrollment{other, member.Pin, member.Address}
		groups := enabledGroups(pairs[other], snap, incoming, id, other, facts[id], peer, now)
		outgoing := meshTarget(member, groups, revoked)
		incoming.Groups = groups
		out := outgoing.DialGrant(facts[id], id, now)
		in := incoming.DialGrant(peer, other, now)
		if out == "" && in == "" {
			continue
		}
		dial := out != "" && (in == "" || id < other)
		grant := in
		if dial {
			grant = out
		}
		if old := g.peers[key]; old != nil && old.external == nil && old.ctx.Err() == nil && old.dial == dial && old.runtime.Handshake.GrantID == grant &&
			reflect.DeepEqual(old.groups, groups) &&
			reflect.DeepEqual(old.runtime.Handshake.Peer, peer) &&
			samePermissions(id, peer.DeviceKey) &&
			samePermissions(other, facts[id].DeviceKey) {
			want[key] = old
			continue
		}
		ctx, cancel := context.WithCancel(g.ctx)
		h := Handshake{Local: local, Remote: remote, Peer: peer, GrantID: grant, Revoked: func(k string) bool { return revoked[k] }}
		self := facts[id]
		r := &Runtime{Keys: c.Keys, Handshake: h, shared: g.activity, Allowed: func() bool {
			if ctx.Err() != nil {
				return false
			}
			if dial {
				return outgoing.DialGrant(self, id, time.Now()) == grant
			}
			return g.activity.Target().DialGrant(peer, other, time.Now()) == grant
		}}
		c.attachPeer(ctx, g, r)
		want[key] = &controllerPeer{ctx: ctx, stop: cancel, runtime: r, dial: dial, groups: groups}
	}
	incoming.Groups = nil
	c.neighbors(g, local, snap, want, incoming, revoked, pairs, now)
	c.edges(g, local, snap, want, incoming, revoked, now)
	for key, p := range g.peers {
		if want[key] != p {
			if p.timer != nil {
				p.timer.Stop()
			}
			p.stop()
		}
	}
	for key, p := range g.peers {
		if want[key] != p {
			p.wg.Wait()
		}
	}
	g.snapshot, g.facts, g.revoked = snap, facts, revoked
	for _, p := range want {
		target.Groups = append(target.Groups, p.groups...)
	}
	g.target.Store(&target)
	c.schedulePairs(g, pairs)
	for key, p := range want {
		if p.dial && g.peers[key] != p {
			session := c.session
			p.wg.Go(func() { redial(p.ctx, session, p.runtime) })
		}
	}
	g.peers = want
	g.publishDNS(id)
}
