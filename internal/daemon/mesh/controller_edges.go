//go:build connect2

package mesh

import (
	"context"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

type edgeDirectory interface {
	MeshEdge(*controlv1.MeshEdge, time.Time) (policy.PinnedKey, time.Time, error)
}

// Edges only originate connections. Never advertise a machine's LAN
// candidates or create a DNS entry for a service identity.
func (c *Controller) edges(g *generation, local Enrollment, snap docs.Snapshot, want map[string]*controllerPeer, incoming authz.Target, revoked map[string]bool, now time.Time) {
	dir, ok := c.Directory.(edgeDirectory)
	edges := c.view.GetEdges()
	if !ok || len(edges) == 0 || len(edges) > 2 {
		return
	}
	seen := map[string]bool{}
	for _, m := range snap.Machines {
		seen[m.Pin.ID] = true
	}
	for _, e := range edges {
		kind := e.GetKind()
		ip := protocol.EdgeIP(kind)
		if !ip.IsValid() || seen[kind] {
			continue
		}
		peer := authz.Peer{Kind: kind}
		grant := incoming.DialGrant(peer, kind, now)
		if grant == "" {
			continue
		}
		pin, until, err := dir.MeshEdge(e, now)
		key := pin.ID
		if err != nil || !now.Before(until) || seen[key] || revoked[key] || want[key] != nil {
			continue
		}
		seen[key], seen[kind] = true, true
		if old := g.peers[key]; old != nil && old.external != nil && old.ctx.Err() == nil && old.runtime.Handshake.Peer.Kind == kind && old.runtime.Handshake.GrantID == grant && g.snapshot.Machines[local.Machine].Policy.Head() == snap.Machines[local.Machine].Policy.Head() {
			old.refreshDeadline(until)
			want[key] = old
			continue
		}
		ctx, stop := context.WithCancel(g.ctx)
		ext := &neighbor{}
		h := Handshake{Local: local, Remote: Enrollment{kind, pin, ip}, Peer: peer, GrantID: grant, Revoked: func(k string) bool { return revoked[k] }}
		r := &Runtime{Keys: c.Keys, Handshake: h, shared: g.activity, Allowed: func() bool {
			at := time.Now()
			return ctx.Err() == nil && at.Unix() < ext.expires.Load() && g.activity.Target().AllowsDialGrant(peer, kind, grant, at)
		}}
		c.attachPeer(ctx, g, r)
		p := &controllerPeer{ctx: ctx, stop: stop, runtime: r, external: ext}
		p.refreshDeadline(until)
		want[key] = p
	}
}
