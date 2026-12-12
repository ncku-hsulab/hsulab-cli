//go:build connect2

package policystore

import (
	"bytes"
	"encoding/json"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

type meshSignerDirectory interface {
	Directory
	VerifyMeshSigner(directory.MeshSignerProof, string, string, string, time.Time) error
}

// MeshNeighbor authenticates a different owner's personal machine without
// receiving the owner's grant list or device chain. The carrier's dial and
// grant hints never authorize traffic or establish roles.
func (s *Store) MeshNeighbor(m *controlv1.MeshNeighbor, now time.Time) (docs.Card, policy.PinnedKey, authz.Peer, time.Time, error) {
	s.mu.Lock()
	dir, ok := s.dir.(meshSignerDirectory)
	local, localKey, owner, kind := s.state.MachineID, s.state.MachineKeyID, s.state.OwnerUserID, s.state.Kind
	verifier, installed := s.verifier, s.doc != nil && !s.removed
	s.mu.Unlock()
	if !ok || !installed || local == "" || localKey == "" || owner == "" || kind != "PERSONAL" || m.GetGrantId() == "" {
		return denyNeighbor()
	}
	var proof docs.CardProof
	if json.Unmarshal(m.CardProof, &proof) != nil || len(proof.Signatures) != 1 || proof.Chains != nil {
		return denyNeighbor()
	}
	canonical, err := jcs.Marshal(proof)
	if err != nil || !bytes.Equal(canonical, m.CardProof) {
		return denyNeighbor()
	}
	b := proof.Card.Enrollment
	id, err := uuid.Parse(proof.Card.Machine)
	if err != nil || id == uuid.Nil || id.String() != proof.Card.Machine || proof.Card.Machine == local ||
		b.Kind != "PERSONAL" || b.Owner == owner || !names.ValidLabel(b.Name) || !docs.ValidEnrollment(b) {
		return denyNeighbor()
	}
	root := m.RootKeyId
	anchor := policy.SignerChain{UserID: b.Owner, RootKeyID: root}
	pin, err := policy.NewEd25519Key(m.PublicKey)
	if err != nil || anchor.Validate() != nil || pin.ID != b.KeyID || pin.ID == localKey || pin.ID == root {
		return denyNeighbor()
	}
	sig := proof.Signatures[0]
	signer, err := policy.PinnedKeyFromRef(policy.SignerRef{
		Type: sig.Type, KeyID: sig.KeyID, PublicKey: policy.EncodeBase64URL(m.SignerPublicKey),
	})
	if err != nil || signer.ID == pin.ID || signer.ID == localKey ||
		(signer.Type == policy.KeyTypeEd25519 && (sig.AuthenticatorData != "" || sig.ClientDataJSON != "" || signer.ID == root)) {
		return denyNeighbor()
	}
	// This call reads the store's current revocations through a callback.
	// Never hold s.mu while checking the Portal attestation.
	var attestation directory.MeshSignerProof
	if json.Unmarshal(m.SignerProof, &attestation) != nil || dir.VerifyMeshSigner(attestation, b.Owner, root, signer.ID, now) != nil {
		return denyNeighbor()
	}
	var validity struct {
		ExpiresAt policy.Timestamp `json:"expiresAt"`
	}
	if json.Unmarshal([]byte(attestation.Body), &validity) != nil || !now.Before(validity.ExpiresAt.Time) {
		return denyNeighbor()
	}
	card, err := docs.VerifyCardProof(proof, identity.Authority{Verifier: verifier, Keys: []policy.PinnedKey{signer}}, proof.Card.Machine, pin)
	if err != nil {
		return denyNeighbor()
	}
	roles, active := dir.Member(b.Owner)
	if !active || !dir.PasskeyBound(b.Owner, root) || !dir.ChainRootCurrent(b.Owner, root) || dir.ChainRootReplaced(b.Owner, root) {
		return denyNeighbor()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed || s.doc == nil || s.state.MachineID != local || s.state.MachineKeyID != localKey || s.state.OwnerUserID != owner || s.state.Kind != kind {
		return denyNeighbor()
	}
	for _, key := range []string{pin.ID, signer.ID, root} {
		if _, revoked := s.state.RevokedKeys[key]; revoked {
			return denyNeighbor()
		}
	}
	if _, revoked := s.state.Revoked[m.GrantId]; revoked {
		return denyNeighbor()
	}
	peer := authz.Peer{Kind: "machine", DeviceKey: pin.ID, User: b.Owner, Owner: b.Owner, ChainRootKeyID: root, Roles: roles}
	return card, pin, peer, validity.ExpiresAt.Time, nil
}

func denyNeighbor() (docs.Card, policy.PinnedKey, authz.Peer, time.Time, error) {
	return docs.Card{}, policy.PinnedKey{}, authz.Peer{}, time.Time{}, errMeshTrust
}
