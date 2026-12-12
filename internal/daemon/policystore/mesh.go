//go:build connect2

package policystore

import (
	"encoding/json"
	"errors"
	"maps"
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
func (s *Store) MeshSnapshot(view *controlv1.MeshView, heads map[string]docs.Head) (docs.Snapshot, map[string]authz.Peer, error) {
	var empty docs.Snapshot
	s.mu.Lock()
	local, localKey, owner, kind := s.state.MachineID, s.state.MachineKeyID, s.state.OwnerUserID, s.state.Kind
	installed, version, head := s.doc != nil && !s.removed, s.state.Version, s.state.HeadHash
	dir := s.dir
	revoked := maps.Clone(s.state.RevokedKeys)
	verifier := s.verifier
	s.mu.Unlock()
	if dir == nil || local == "" || !installed {
		return empty, nil, errMeshTrust
	}
	// Even a list containing only empty receipts is invalid on personal machines.
	for _, m := range view.GetMachines() {
		if len(m.GetApprovals()) > 0 && (m.GetMachineId() != local || kind != KindLabMachine) {
			return empty, nil, errMeshTrust
		}
	}
	admins, expiry := s.Admins()
	if !time.Now().Before(expiry) {
		admins = nil
	}
	authority := func(chains []policy.SignerChain) identity.Authority {
		return identity.Authority{Verifier: verifier, Chains: chains, Revoked: revoked}
	}
	genesis := map[string]policy.MachinePolicy{}
	trust := docs.Trust{Admins: authority(admins), Machine: func(id string, raw []byte, pin policy.PinnedKey) (identity.Authority, error) {
		var none identity.Authority
		env, err := policy.DecodeEnvelope(raw)
		if err != nil {
			return none, err
		}
		// A local LAB genesis identifies the installed machine only. Its
		// original administrator may since have left or rotated their keys.
		check := revoked
		if id == local && kind == KindLabMachine {
			check = nil
		}
		ap, err := verifier.VerifyGenesisBundle(env, check)
		if err != nil {
			return none, err
		}
		g := ap.Genesis
		if g.MachineID != id || g.MachineKeyID != pin.ID {
			return none, errMeshTrust
		}
		if _, bad := revoked[pin.ID]; bad {
			return none, errMeshTrust
		}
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
		var pins []policy.SignerChain
		for _, sc := range g.Signers {
			if sc.UserID == g.OwnerUserID && dir.PasskeyBound(sc.UserID, sc.RootKeyID) && dir.ChainRootCurrent(sc.UserID, sc.RootKeyID) {
				pins = append(pins, sc)
			}
		}
		if len(pins) == 0 {
			return none, errMeshTrust
		}
		return authority(pins), nil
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
		b, g := m.Policy.Enrollment(), genesis[id]
		if !names.ValidLabel(b.Name) || b.Kind != g.Kind || b.Owner != g.OwnerUserID {
			return empty, nil, errMeshTrust
		}
		peer := authz.Peer{Kind: "shared", DeviceKey: m.Pin.ID}
		if b.Kind == "PERSONAL" {
			roles, ok := dir.Member(b.Owner)
			if !ok {
				return empty, nil, errMeshTrust
			}
			peer.Kind, peer.User, peer.Owner, peer.Roles = "machine", b.Owner, b.Owner, roles
			for _, sc := range g.Signers {
				if sc.UserID == b.Owner && dir.PasskeyBound(sc.UserID, sc.RootKeyID) && dir.ChainRootCurrent(sc.UserID, sc.RootKeyID) {
					peer.ChainRootKeyID = sc.RootKeyID
					break
				}
			}
			if peer.ChainRootKeyID == "" {
				return empty, nil, errMeshTrust
			}
		}
		peers[id] = peer
	}
	return snap, peers, nil
}

func (s *Store) MeshRevocations() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := map[string]bool{}
	for k := range s.state.Revoked {
		r[k] = true
	}
	for k := range s.state.RevokedKeys {
		r[k] = true
	}
	return r
}
