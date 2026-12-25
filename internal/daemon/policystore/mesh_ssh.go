//go:build connect2

package policystore

import (
	"maps"
	"slices"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// MeshLoginKeys returns the CLI signing keys proven by the current personal
// machine policy. The controller supplies the entry from its accepted view,
// which also enforces monotonic heads across updates. A machine key, a Passkey
// and a delegated browser session can never stand in for a CLI login. A revoked
// key is never returned. A revoked root still names the chain of the live keys.
func (s *Store) MeshLoginKeys(m *controlv1.MeshMachine, user, root string) []string {
	id, history := m.GetMachineId(), m.GetPolicies()
	if id == "" || user == "" || root == "" || len(history) == 0 {
		return nil
	}
	s.mu.Lock()
	verifier, revoked := s.verifier, maps.Clone(s.state.RevokedKeys)
	s.mu.Unlock()

	// Independently bind the offered machine to its genesis, the expected
	// owner and the exact requested root. Chains are not themselves covered
	// by the policy payload's signature, so replay them below as well.
	anchor := policy.SignerChain{UserID: user, RootKeyID: root}
	trust := docs.Trust{Machine: func(machine string, raw []byte, pin policy.PinnedKey) (identity.Authority, error) {
		env, err := policy.DecodeEnvelope(raw)
		if err != nil {
			return identity.Authority{}, err
		}
		ap, err := verifier.VerifyGenesisBundle(env, nil)
		if err != nil {
			return identity.Authority{}, err
		}
		g := ap.Genesis
		if _, bad := revoked[pin.ID]; bad || g.MachineID != machine || g.MachineKeyID != pin.ID || g.Kind != "PERSONAL" ||
			g.OwnerUserID != user || !slices.Contains(g.Signers, anchor) || s.anchorGenesis(g) != nil {
			return identity.Authority{}, errMeshTrust
		}
		return identity.Authority{Verifier: verifier, Chains: []policy.SignerChain{anchor}, Revoked: revoked}, nil
	}}
	view, err := docs.VerifyView(&controlv1.MeshView{Machines: []*controlv1.MeshMachine{m}}, id, trust, nil)
	if err != nil {
		return nil
	}
	enrollment := view.Machines[id].Policy.Enrollment()
	if enrollment.Kind != "PERSONAL" || enrollment.Owner != user {
		return nil
	}
	env, err := policy.DecodeEnvelope(history[len(history)-1])
	if err != nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc == nil || s.dir == nil || !maps.Equal(revoked, s.state.RevokedKeys) || userDisabled(s.dir, user) ||
		!s.dir.PasskeyBound(user, root) || !s.dir.ChainRootCurrent(user, root) || s.chainRootReplacedLocked(user, root) {
		return nil
	}
	if _, active := s.dir.Member(user); !active {
		return nil
	}
	var ids []string
	seen := map[string]bool{}
	for _, proof := range env.Chains {
		chain, _, e := s.replayLinksLocked(proof.Links, false)
		if e != nil || chain.UserID != user || len(chain.Keys) == 0 || chain.Keys[0].ID != root {
			continue
		}
		if !slices.ContainsFunc(env.Signatures, func(sig policy.Signature) bool {
			return slices.ContainsFunc(chain.Keys, func(k policy.PinnedKey) bool { return k.ID == sig.KeyID })
		}) {
			continue
		}
		// DeviceChain keeps MACHINE links in Machines, separate from Keys.
		for _, key := range chain.Keys {
			if _, bad := revoked[key.ID]; bad || key.Type != policy.KeyTypeEd25519 || key.ID == enrollment.KeyID || seen[key.ID] {
				continue
			}
			seen[key.ID] = true
			ids = append(ids, key.ID)
		}
	}
	return ids
}
