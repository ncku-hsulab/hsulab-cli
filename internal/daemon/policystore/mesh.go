//go:build connect2

package policystore

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

var errMeshTrust = errors.New("mesh directory does not match enrollment")

type meshLabVerifier interface {
	VerifyLabApproval(directory.MeshSignerProof, string, string, uint64, policy.Signature, time.Time) (policy.PinnedKey, time.Time, error)
}

// MeshSnapshot anchors human signatures to the same Passkey roots as enrollment.
// No claimed owner, role or shared-machine flag is inherited from a carrier.
// Another machine whose own facts do not verify is left out (Snapshot.Refused)
// and does not stop the others. Leaving one out only takes access away: what
// may reach this machine is decided by its own policy.
func (s *Store) MeshSnapshot(view *controlv1.MeshView, heads map[string]docs.Head) (docs.Snapshot, map[string]authz.Peer, error) {
	var empty docs.Snapshot
	s.mu.Lock()
	local, localKey, owner, kind := s.state.MachineID, s.state.MachineKeyID, s.state.OwnerUserID, s.state.Kind
	installed, version, head := s.doc != nil && !s.removed, s.state.Version, s.state.HeadHash
	dir := s.dir
	verifier := s.verifier
	s.mu.Unlock()
	// A daemon receives scoped pair proofs, never an administrator roster.
	if dir == nil || local == "" || !installed || len(view.GetGroups()) != 0 {
		return empty, nil, errMeshTrust
	}
	// Even a list containing only empty receipts is invalid on personal machines.
	unexpected := map[string]bool{}
	for _, m := range view.GetMachines() {
		if len(m.GetApprovals()) > 0 && (m.GetMachineId() != local || kind != KindLabMachine) {
			unexpected[m.GetMachineId()] = true
		}
	}
	genesis := map[string]policy.MachinePolicy{}
	trust := docs.Trust{Machine: func(id string, raw []byte, pin policy.PinnedKey) (identity.Authority, error) {
		var none identity.Authority
		if unexpected[id] {
			return none, errMeshTrust
		}
		ap, err := s.verifyMeshGenesis(verifier, id, raw, pin)
		if err != nil {
			return none, err
		}
		g := ap.Genesis
		if id == local && (pin.ID != localKey || g.OwnerUserID != owner || g.Kind != kind) {
			return none, errMeshTrust
		}
		genesis[id] = g
		if g.Kind == KindLabMachine {
			if id != local || (version == 1 && ap.HeadHash != head) {
				return none, errMeshTrust
			}
			return none, nil
		}
		if s.anchorGenesis(g) != nil {
			return none, errMeshTrust
		}
		chain, ok := ownerChain(dir, g)
		if !ok {
			return none, errMeshTrust
		}
		return identity.Authority{Verifier: verifier, Chains: []policy.SignerChain{chain}, Revoked: s.RevokedKeys(chain.UserID)}, nil
	}}
	now := time.Now()
	trust.MachineVersion = func(id string, env policy.Envelope, version uint64, approval []byte, current identity.Authority) (identity.Authority, error) {
		g := genesis[id]
		if g.Kind != KindLabMachine {
			return current, nil
		}
		// The projection checks the salted document shape. VerifyView still
		// checks the commitment signature and predecessor after this lookup.
		checker, ok := dir.(meshLabVerifier)
		var proof directory.MeshSignerProof
		if !ok || len(env.Signatures) != 1 || json.Unmarshal(approval, &proof) != nil {
			return identity.Authority{}, errMeshTrust
		}
		card, err := docs.ExtractCardProof(env)
		if err != nil || card.Card.Enrollment.Kind != g.Kind || card.Card.Enrollment.Owner != g.OwnerUserID {
			return identity.Authority{}, errMeshTrust
		}
		key, _, err := checker.VerifyLabApproval(proof, id, card.PolicyHash, version, env.Signatures[0], now)
		if err != nil || key.ID == localKey {
			return identity.Authority{}, errMeshTrust
		}
		return identity.Authority{Verifier: verifier, Keys: []policy.PinnedKey{key}}, nil
	}
	snap, err := docs.VerifyView(view, local, trust, heads)
	if err != nil {
		return empty, nil, err
	}
	peers := map[string]authz.Peer{}
	for id, m := range snap.Machines {
		peer, err := meshPeer(dir, genesis[id], m)
		if err != nil && id == local {
			return empty, nil, err
		}
		if err != nil {
			leaveOut(&snap, id, heads, err)
			continue
		}
		peers[id] = peer
	}
	return snap, peers, nil
}

// verifyMeshGenesis checks that raw enrolled machine id with the key pin, and that its owner did not revoke this key. The
// key that signed the enrollment may be revoked: the newest rules name the machine key, and a live key signed them
// (PROTOCOL.md 12.35, rule 1).
func (s *Store) verifyMeshGenesis(verifier policy.Verifier, id string, raw []byte, pin policy.PinnedKey) (policy.VerifiedApproval, error) {
	env, err := policy.DecodeEnvelope(raw)
	if err != nil {
		return policy.VerifiedApproval{}, err
	}
	ap, err := verifier.VerifyGenesisBundle(env, nil)
	if err != nil {
		return policy.VerifiedApproval{}, err
	}
	owner := ap.Genesis.OwnerUserID
	if s.RevokedKeys(owner).Has(owner, pin.ID) || ap.Genesis.MachineID != id || ap.Genesis.MachineKeyID != pin.ID {
		return policy.VerifiedApproval{}, errMeshTrust
	}
	return ap, nil
}

// ownerChain returns the chain g pins for its owner, if the directory still binds it to them.
func ownerChain(dir Directory, g policy.MachinePolicy) (policy.SignerChain, bool) {
	for _, sc := range g.Signers {
		if sc.UserID == g.OwnerUserID && dir.PasskeyBound(sc.UserID, sc.RootKeyID) {
			return sc, true
		}
	}
	return policy.SignerChain{}, false
}

// leaveOut removes a machine from a verified view. Its head stays where it was before the view, as VerifyView does for
// a machine it refuses itself.
func leaveOut(snap *docs.Snapshot, id string, previous map[string]docs.Head, why error) {
	delete(snap.Machines, id)
	snap.Refused[id] = why
	key := "machine/" + id
	delete(snap.Heads, key)
	if head, ok := previous[key]; ok {
		snap.Heads[key] = head
	}
}

// meshPeer compares a verified policy with the enrollment and the directory.
func meshPeer(dir Directory, g policy.MachinePolicy, m docs.Member) (authz.Peer, error) {
	b := m.Policy.Enrollment()
	if !names.ValidLabel(b.Name) || b.Kind != g.Kind || b.Owner != g.OwnerUserID {
		return authz.Peer{}, errMeshTrust
	}
	if b.Kind != "PERSONAL" {
		return authz.Peer{Kind: "shared", DeviceKey: m.Pin.ID}, nil
	}
	roles, active := dir.Member(b.Owner)
	chain, bound := ownerChain(dir, g)
	if !active || !bound {
		return authz.Peer{}, errMeshTrust
	}
	return authz.Peer{Kind: "machine", DeviceKey: m.Pin.ID, User: b.Owner, Owner: b.Owner, Roles: roles, ChainRootKeyID: chain.RootKeyID}, nil
}

// RevokedGrants returns the revoked grant IDs. Whether a machine's key is revoked depends on its owner, so MeshSnapshot,
// MeshNeighbor and MeshGroupNeighbor decide that themselves.
func (s *Store) RevokedGrants() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := map[string]bool{}
	for id := range s.state.Revoked {
		r[id] = true
	}
	return r
}
