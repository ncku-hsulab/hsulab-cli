//go:build connect2

package policystore

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
)

type meshGroupVerifier interface {
	VerifyGroupApproval(directory.MeshSignerProof, string, string, uint64, policy.Signature, time.Time) (policy.PinnedKey, time.Time, error)
}

// MeshPair is one current membership proof. It does not grant a connection.
type MeshPair struct {
	ID    string
	Group docs.VerifiedGroup
	Until time.Time
}

// MeshPairs indexes verified pairs by remote machine ID.
type MeshPairs map[string][]MeshPair

// MeshGroupPairs advances only authenticated group heads in the new snapshot.
// Missing or invalid proofs withdraw these permissions without preventing
// ordinary sharing. A member can join after the first version.
func (s *Store) MeshGroupPairs(view *controlv1.MeshView, heads map[string]docs.Head, now time.Time) MeshPairs {
	s.mu.Lock()
	local, verifier := s.state.MachineID, s.verifier
	dir, ok := s.dir.(meshGroupVerifier)
	installed := s.doc != nil && !s.removed
	s.mu.Unlock()
	if !ok || !installed || local == "" || heads == nil || len(view.GetGroupPairs()) == 0 {
		return nil
	}
	pairs := MeshPairs{}
	for _, wire := range view.GetGroupPairs() {
		var p docs.PairProof
		var receipt directory.MeshSignerProof
		if json.Unmarshal(wire.GetPairProof(), &p) != nil || len(p.Signatures) != 1 || p.Source.MachineID != local ||
			json.Unmarshal(wire.GetApproval(), &receipt) != nil {
			continue
		}
		raw, err := jcs.Marshal(p)
		if err != nil || !bytes.Equal(raw, wire.PairProof) {
			continue
		}
		c, remote := p.Commitment, p.Target.MachineID
		raw, err = jcs.Marshal(c)
		if err != nil {
			continue
		}
		hash := policy.HashBase64URL(raw)
		index := "group/" + c.GroupID
		old := heads[index]
		if c.Version < old.Version || (c.Version == old.Version && hash != old.Hash) ||
			(c.Version == old.Version+1 && c.PrevHash != old.Hash) {
			continue
		}
		pin, until, err := dir.VerifyGroupApproval(receipt, c.GroupID, hash, c.Version, p.Signatures[0], now)
		if err != nil {
			continue
		}
		group, err := docs.VerifyPairProof(p, identity.Authority{Verifier: verifier, Keys: []policy.PinnedKey{pin}}, c.GroupID, local, remote)
		if err != nil {
			continue
		}
		heads[index] = group.Head()
		pairs[remote] = append(pairs[remote], MeshPair{ID: c.GroupID, Group: group, Until: until})
	}
	// A newer receipt in the same message supersedes every older projection,
	// including those for different peers. Retain just one proof per pair.
	for remote, list := range pairs {
		seen := map[string]bool{}
		latest := list[:0]
		for _, p := range list {
			if !seen[p.ID] && p.Group.Head() == heads["group/"+p.ID] {
				latest = append(latest, p)
				seen[p.ID] = true
			}
		}
		pairs[remote] = latest
	}
	return pairs
}
