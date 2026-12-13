//go:build connect2

package mesh

import (
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

type pairDirectory interface {
	MeshGroupPairs(*controlv1.MeshView, map[string]docs.Head, time.Time) policystore.MeshPairs
	MeshGroupNeighbor(*controlv1.MeshNeighbor, policystore.MeshPairs, time.Time) (docs.Card, policy.PinnedKey, authz.Peer, time.Time, error)
}

// Keep a single expiry timer per view. A refresh can renew the same proof
// without replacing its tunnel. At expiry rebuild only affected links.
func (c *Controller) schedulePairs(g *generation, pairs policystore.MeshPairs) {
	var next time.Time
	for _, list := range pairs {
		for _, pair := range list {
			if next.IsZero() || pair.Until.Before(next) {
				next = pair.Until
			}
		}
	}
	if g.pairExpiry.Equal(next) {
		return
	}
	if g.pairTimer != nil {
		g.pairTimer.Stop()
	}
	g.pairExpiry = next
	if !next.IsZero() {
		g.pairTimer = time.AfterFunc(time.Until(next), func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.active == g && g.pairExpiry.Equal(next) {
				_ = c.refresh()
			}
		})
	}
}

// Require a usable grant for this particular group. A separate personal
// grant or a second, unrelated group cannot stand in for this opt-in.
func acceptsPair(pair policystore.MeshPair, grants []docs.Grant, target authz.Target, peer authz.Peer, remote string, now time.Time) bool {
	target.Groups = []docs.VerifiedGroup{pair.Group}
	for _, grant := range grants {
		if grant.Grantee.Type == "group" && grant.Grantee.ID == pair.ID && target.AllowsDialGrant(peer, remote, grant.ID, now) {
			return true
		}
	}
	return false
}

// Both policies are visible for a same-owner link. Other owners reveal
// only a signed card, and enforce their half at their own receiving daemon.
func enabledGroups(list []policystore.MeshPair, snap docs.Snapshot, incoming authz.Target, local, remote string, self, peer authz.Peer, now time.Time) []docs.VerifiedGroup {
	if len(list) == 0 {
		return nil
	}
	grants := snap.Machines[local].Policy.Grants()
	other, full := snap.Machines[remote]
	var outgoing authz.Target
	var theirs []docs.Grant
	if full {
		outgoing = meshTarget(other, nil, incoming.Revoked)
		theirs = other.Policy.Grants()
	}
	var groups []docs.VerifiedGroup
	for _, pair := range list {
		if !now.Before(pair.Until) || !acceptsPair(pair, grants, incoming, peer, remote, now) {
			continue
		}
		if full && !acceptsPair(pair, theirs, outgoing, self, local, now) {
			continue
		}
		groups = append(groups, pair.Group)
	}
	return groups
}
