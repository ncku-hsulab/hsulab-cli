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

type meshSignerVerifier interface {
	VerifyMeshSigner(directory.MeshSignerProof, string, string, string, time.Time) error
}

type meshSignerDirectory interface {
	Directory
	meshSignerVerifier
}

// MeshNeighbor authenticates a scoped personal or shared machine without
// receiving the owner's grant list or device chain. The carrier's dial and
// grant hints never authorize traffic or establish roles.
func (s *Store) MeshNeighbor(m *controlv1.MeshNeighbor, now time.Time) (docs.Card, policy.PinnedKey, authz.Peer, time.Time, error) {
	return s.MeshGroupNeighbor(m, nil, now)
}

// MeshGroupNeighbor also permits reciprocal LAB links for a verified pair.
// Each endpoint must separately check its own signed group grant.
func (s *Store) MeshGroupNeighbor(m *controlv1.MeshNeighbor, pairs MeshPairs, now time.Time) (docs.Card, policy.PinnedKey, authz.Peer, time.Time, error) {
	s.mu.Lock()
	dir, ok := s.dir.(meshSignerDirectory)
	local, localKey, owner, kind := s.state.MachineID, s.state.MachineKeyID, s.state.OwnerUserID, s.state.Kind
	verifier, installed := s.verifier, s.doc != nil && !s.removed
	s.mu.Unlock()
	if !ok || !installed || local == "" || localKey == "" || (kind != "PERSONAL" && kind != KindLabMachine) || (kind == "PERSONAL" && owner == "") {
		return denyNeighbor()
	}
	n, err := verifyMeshCard(m, localKey, dir, verifier, now)
	if err != nil || n.card.Machine == local {
		return denyNeighbor()
	}
	b, root := n.card.Enrollment, m.RootKeyId
	paired := false
	if m.GetReciprocal() {
		for _, p := range pairs[n.card.Machine] {
			if now.Before(p.Until) && p.Group.Includes(p.ID, local, n.card.Machine) {
				paired = true
				break
			}
		}
	}
	peer := authz.Peer{Kind: "shared", DeviceKey: n.pin.ID}
	check := []string{n.pin.ID}
	if b.Kind == KindLabMachine {
		if (!paired && (kind != "PERSONAL" || !m.GetDial() || m.GetReciprocal())) ||
			(kind == KindLabMachine && m.GetDial() != (local < n.card.Machine)) {
			return denyNeighbor()
		}
	} else {
		if (kind == "PERSONAL" && b.Owner == owner) || (!paired && kind == KindLabMachine && (m.GetDial() || m.GetReciprocal())) {
			return denyNeighbor()
		}
		roles, active := dir.Member(b.Owner)
		if !active || !dir.PasskeyBound(b.Owner, root) || !dir.ChainRootCurrent(b.Owner, root) || dir.ChainRootReplaced(b.Owner, root) {
			return denyNeighbor()
		}
		peer = authz.Peer{Kind: "machine", DeviceKey: n.pin.ID, User: b.Owner, Owner: b.Owner, ChainRootKeyID: root, Roles: roles}
		// The root only names the chain, so it may be revoked. The signer may not.
		check = append(check, n.signerID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed || s.doc == nil || s.state.MachineID != local || s.state.MachineKeyID != localKey || s.state.OwnerUserID != owner || s.state.Kind != kind {
		return denyNeighbor()
	}
	for _, key := range check {
		if _, revoked := s.state.RevokedKeys[key]; revoked {
			return denyNeighbor()
		}
	}
	if _, revoked := s.state.Revoked[m.GrantId]; revoked {
		return denyNeighbor()
	}

	return n.card, n.pin, peer, n.until, nil
}

type verifiedNeighbor struct {
	card     docs.Card
	pin      policy.PinnedKey
	signerID string
	until    time.Time
}

// Both ordinary neighbors and dedicated services verify the same public
// projection. Routing hints are not signed by the card owner.
func verifyMeshCard(m *controlv1.MeshNeighbor, localKey string, trust meshSignerVerifier, verifier policy.Verifier, now time.Time) (verifiedNeighbor, error) {
	if m.GetGrantId() == "" || localKey == "" {
		return verifiedNeighbor{}, errMeshTrust
	}
	var proof docs.CardProof
	if json.Unmarshal(m.CardProof, &proof) != nil || len(proof.Signatures) != 1 || proof.Chains != nil {
		return verifiedNeighbor{}, errMeshTrust
	}
	canonical, err := jcs.Marshal(proof)
	if err != nil || !bytes.Equal(canonical, m.CardProof) {
		return verifiedNeighbor{}, errMeshTrust
	}
	b := proof.Card.Enrollment
	id, err := uuid.Parse(proof.Card.Machine)
	if err != nil || id == uuid.Nil || id.String() != proof.Card.Machine ||
		!names.ValidLabel(b.Name) || !docs.ValidEnrollment(b) {
		return verifiedNeighbor{}, errMeshTrust
	}
	root := m.RootKeyId
	anchor := policy.SignerChain{UserID: b.Owner, RootKeyID: root}
	pin, err := policy.NewEd25519Key(m.PublicKey)
	if err != nil || pin.ID != b.KeyID || pin.ID == localKey {
		return verifiedNeighbor{}, errMeshTrust
	}
	if b.Kind == KindLabMachine {
		return verifyLabCard(m, proof, trust, verifier, pin, localKey, now)
	}
	if anchor.Validate() != nil || pin.ID == root || root == localKey {
		return verifiedNeighbor{}, errMeshTrust
	}
	sig := proof.Signatures[0]
	signer, err := policy.PinnedKeyFromRef(policy.SignerRef{
		Type: sig.Type, KeyID: sig.KeyID, PublicKey: policy.EncodeBase64URL(m.SignerPublicKey),
	})
	if err != nil || signer.ID == pin.ID || signer.ID == localKey ||
		(signer.Type == policy.KeyTypeEd25519 && (sig.AuthenticatorData != "" || sig.ClientDataJSON != "" || signer.ID == root)) {
		return verifiedNeighbor{}, errMeshTrust
	}
	// The daemon's verifier reads current revocations through a callback.
	// Never hold s.mu while checking the Portal attestation.
	var attestation directory.MeshSignerProof
	if json.Unmarshal(m.SignerProof, &attestation) != nil || trust.VerifyMeshSigner(attestation, b.Owner, root, signer.ID, now) != nil {
		return verifiedNeighbor{}, errMeshTrust
	}
	var validity struct {
		ExpiresAt policy.Timestamp `json:"expiresAt"`
	}
	if json.Unmarshal([]byte(attestation.Body), &validity) != nil || !now.Before(validity.ExpiresAt.Time) {
		return verifiedNeighbor{}, errMeshTrust
	}
	card, err := docs.VerifyCardProof(proof, identity.Authority{Verifier: verifier, Keys: []policy.PinnedKey{signer}}, proof.Card.Machine, pin)
	if err != nil {
		return verifiedNeighbor{}, errMeshTrust
	}
	return verifiedNeighbor{card: card, pin: pin, signerID: signer.ID, until: validity.ExpiresAt.Time}, nil
}

func denyNeighbor() (docs.Card, policy.PinnedKey, authz.Peer, time.Time, error) {
	return docs.Card{}, policy.PinnedKey{}, authz.Peer{}, time.Time{}, errMeshTrust
}

// A shared target never acts for its registering user. The administrator's
// key is authoritative only for the salted policy hash in this exact card.
func verifyLabCard(m *controlv1.MeshNeighbor, proof docs.CardProof, trust meshSignerVerifier, verifier policy.Verifier, pin policy.PinnedKey, localKey string, now time.Time) (verifiedNeighbor, error) {
	v, ok := trust.(meshLabVerifier)
	var receipt directory.MeshSignerProof
	if !ok || m.RootKeyId != "" || len(m.SignerPublicKey) != 0 || json.Unmarshal(m.SignerProof, &receipt) != nil {
		return verifiedNeighbor{}, errMeshTrust
	}
	signer, until, err := v.VerifyLabApproval(receipt, proof.Card.Machine, proof.PolicyHash, 0, proof.Signatures[0], now)
	if err != nil || signer.ID == pin.ID || signer.ID == localKey {
		return verifiedNeighbor{}, errMeshTrust
	}
	card, err := docs.VerifyCardProof(proof, identity.Authority{Verifier: verifier, Keys: []policy.PinnedKey{signer}}, proof.Card.Machine, pin)
	if err != nil {
		return verifiedNeighbor{}, errMeshTrust
	}
	return verifiedNeighbor{card: card, pin: pin, until: until, signerID: signer.ID}, nil
}
