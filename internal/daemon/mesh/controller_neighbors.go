//go:build connect2

package mesh

import (
	"context"
	"crypto/ecdh"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"sync/atomic"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

type neighborDirectory interface {
	MeshNeighbor(*controlv1.MeshNeighbor, time.Time) (docs.Card, policy.PinnedKey, authz.Peer, time.Time, error)
}

type neighbor struct {
	reciprocal bool
	card       docs.Card
	expires    atomic.Int64
}

func (p *controllerPeer) refreshDeadline(until time.Time) {
	if p.timer != nil && p.external.expires.Load() == until.Unix() {
		return
	}
	p.external.expires.Store(until.Unix())
	if p.timer != nil {
		p.timer.Stop()
	}
	// A concurrent refresh can supersede this timer. Never expire a newer proof.
	p.timer = time.AfterFunc(time.Until(until), func() {
		if time.Now().Unix() >= p.external.expires.Load() {
			p.stop()
		}
	})
}

func (c *Controller) attachPeer(ctx context.Context, g *generation, r *Runtime) {
	r.Open = func(life context.Context, b protocol.Binding, p PeerStream, _ *ecdh.PrivateKey, _ *Activity) (Pair, error) {
		if b != g.stack.Binding() || ctx.Err() != nil {
			return nil, errHandshake
		}
		if c.Direct && !protocol.EdgeIP(p.Peer.Kind).IsValid() {
			d, e := DiscoverDirect(life, b, p, r.Handshake.Remote.Pin, c.Keys.Identity, c.STUNServer)
			if e != nil {
				return nil, e
			}
			p.Direct = d
		}
		pair, e := g.stack.Attach(p)
		if e != nil && p.Direct != nil {
			_ = p.Direct.Conn.Close()
		}
		if e != nil {
			return nil, fmt.Errorf("%w: %w", errAttach, e)
		}
		return pair, nil
	}
}

// claimedName reads the name in a machine's newest rules without trusting them.
// Use it only to keep the name from others.
func claimedName(m *controlv1.MeshMachine) string {
	history := m.GetPolicies()
	if len(history) == 0 {
		return ""
	}
	env, err := policy.DecodeEnvelope(history[len(history)-1])
	if err != nil {
		return ""
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	var p docs.Policy
	if err != nil || json.Unmarshal(raw, &p) != nil || p.Enrollment == nil {
		return ""
	}
	return p.Enrollment.Name
}

// A neighbor has no readable remote policy. The recipient's own signed
// policy is always the only authority for delivery, including UDP and ICMP.
func (c *Controller) neighbors(g *generation, local Enrollment, snap docs.Snapshot, want map[string]*controllerPeer, incoming authz.Target, revoked map[string]bool, pairs policystore.MeshPairs, now time.Time) {
	dir, ok := c.Directory.(neighborDirectory)
	if !ok || len(c.view.GetNeighbors()) == 0 {
		return
	}
	ids, names, ips, keys := map[string]bool{}, map[string]bool{}, map[netip.Addr]bool{}, map[string]bool{}
	for id, m := range snap.Machines {
		b := m.Policy.Enrollment()
		ids[id], names[b.Name], ips[m.Address], keys[m.Pin.ID] = true, true, true, true
	}
	// A machine that was left out keeps its place: nobody else's machine may
	// take over its name, address or key while it is closed.
	for _, m := range c.view.GetMachines() {
		if snap.Refused[m.GetMachineId()] == nil {
			continue
		}
		ids[m.GetMachineId()], names[claimedName(m)], keys[policy.KeyIDFor(m.GetPublicKey())] = true, true, true
		if ip, ok := protocol.ParseNodeIP(m.GetAddress()); ok {
			ips[ip] = true
		}
	}
	lookup := dir.MeshNeighbor
	if paired, ok := dir.(pairDirectory); ok && len(pairs) != 0 {
		lookup = func(n *controlv1.MeshNeighbor, at time.Time) (docs.Card, policy.PinnedKey, authz.Peer, time.Time, error) {
			return paired.MeshGroupNeighbor(n, pairs, at)
		}
	}
	for _, n := range c.view.GetNeighbors() {
		card, pin, peer, until, err := lookup(n, now)
		id, key, b, grant, dial := card.Machine, pin.ID, card.Enrollment, n.GetGrantId(), n.GetDial()
		ip, leased := protocol.ParseNodeIP(n.GetAddress())
		if err != nil || !leased || !now.Before(until) || revoked[key] || revoked[grant] || grant == "" || ids[id] || keys[key] || names[b.Name] || ips[ip] {
			continue
		}
		var groups []docs.VerifiedGroup
		if n.GetReciprocal() {
			groups = enabledGroups(pairs[id], snap, incoming, local.Machine, id, authz.Peer{}, peer, now)
			if len(groups) == 0 && (peer.Kind == "shared" || snap.Machines[local.Machine].Policy.Enrollment().Kind == policystore.KindLabMachine) {
				continue
			}
		}
		incoming.Groups = groups
		if !dial && !incoming.AllowsDialGrant(peer, id, grant, now) {
			continue
		}
		ids[id], names[b.Name], ips[ip], keys[key] = true, true, true, true
		if old := g.peers[key]; old != nil && old.external != nil && old.external.card == card && old.runtime.Handshake.Remote.IP == ip && old.external.reciprocal == n.GetReciprocal() && old.ctx.Err() == nil && old.dial == dial && old.runtime.Handshake.GrantID == grant && reflect.DeepEqual(old.runtime.Handshake.Peer, peer) &&
			reflect.DeepEqual(old.groups, groups) && reflect.DeepEqual(relevantGrants(g.snapshot.Machines[local.Machine], key, g.revoked), relevantGrants(snap.Machines[local.Machine], key, revoked)) {
			old.refreshDeadline(until)
			want[key] = old
			continue
		}
		ctx, stop := context.WithCancel(g.ctx)
		ext := &neighbor{card: card, reciprocal: n.GetReciprocal()}
		h := Handshake{Local: local, Remote: Enrollment{id, pin, ip}, Peer: peer, GrantID: grant, Revoked: func(k string) bool { return revoked[k] }}
		r := &Runtime{Keys: c.Keys, Handshake: h, shared: g.activity, CrossOwner: true, Allowed: func() bool {
			at := time.Now()
			return ctx.Err() == nil && at.Unix() < ext.expires.Load() && (dial || g.activity.Target().AllowsDialGrant(peer, id, grant, at))
		}}
		c.attachPeer(ctx, g, r)
		p := &controllerPeer{ctx: ctx, stop: stop, runtime: r, dial: dial, external: ext, groups: groups}
		p.refreshDeadline(until)
		want[key] = p
	}
}
