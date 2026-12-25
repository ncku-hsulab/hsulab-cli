package directory

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// MeshSignerProof is a short-lived Portal attestation for one mesh signing key.
type MeshSignerProof Proof

var errMeshSigner = errors.New("directory: invalid mesh signer proof")

// UnmarshalJSON accepts any outer field order but no duplicate, missing or
// additional fields. The inner body stays byte-for-byte as signed by Portal.
func (p *MeshSignerProof) UnmarshalJSON(raw []byte) error {
	var proof Proof
	if err := json.Unmarshal(raw, &proof); err != nil {
		return err
	}
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		return err
	}
	exact, err := jcs.Marshal(proof)
	if err != nil || !bytes.Equal(canonical, exact) {
		return errMeshSigner
	}
	*p = MeshSignerProof(proof)
	return nil
}

type meshSignerBody struct {
	Type      string           `json:"type"`
	UserID    string           `json:"userId"`
	RootKeyID string           `json:"rootKeyId"`
	KeyID     string           `json:"keyId"`
	IssuedAt  policy.Timestamp `json:"issuedAt"`
	ExpiresAt policy.Timestamp `json:"expiresAt"`
}

// SetMeshSignerTrust binds verification to the rotating Portal stream keys
// and the daemon's verified revocation table, never to relay-supplied keys.
func (c *Cache) SetMeshSignerTrust(keys *KeySet, revoked func(userIDs ...string) policy.Revocations) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.streamKeys, c.revokedKeys = keys, revoked
}

// VerifyMeshSigner checks only Portal's signed, time-limited binding.
// Dedicated ingress services receive no member directory. Ordinary daemons
// must use Cache.VerifyMeshSigner to check current membership and revocations.
func (keys *KeySet) VerifyMeshSigner(proof MeshSignerProof, user, root, key string, now time.Time) error {
	if keys == nil || user == "" || root == "" || key == "" {
		return errMeshSigner
	}
	if err := keys.verifySignature(Proof(proof)); err != nil {
		return err
	}
	var body meshSignerBody
	if err := json.Unmarshal([]byte(proof.Body), &body); err != nil {
		return errMeshSigner
	}
	raw, err := jcs.Marshal(body)
	if err != nil || string(raw) != proof.Body || body.Type != "hsulab.mesh-signer/1" ||
		body.UserID != user || body.RootKeyID != root || body.KeyID != key ||
		body.ExpiresAt.Sub(body.IssuedAt.Time) != 10*time.Minute ||
		now.Before(body.IssuedAt.Time) || !now.Before(body.ExpiresAt.Time) {
		return errMeshSigner
	}
	return nil
}

// VerifyMeshSigner checks the signed binding and current directory state.
// The caller must separately verify the document signature against key.
func (c *Cache) VerifyMeshSigner(proof MeshSignerProof, user, root, key string, now time.Time) error {
	c.mu.Lock()
	keys, revoked := c.streamKeys, c.revokedKeys
	c.mu.Unlock()
	if revoked == nil {
		return errMeshSigner
	}
	if err := keys.VerifyMeshSigner(proof, user, root, key, now); err != nil {
		return err
	}
	// The policy store itself consults the directory. Never take its lock
	// while holding the directory lock. A revoked root still names the chain:
	// only the key that signed must be live.
	if revoked(user).Has(user, key) {
		return errMeshSigner
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.have || now.Sub(c.at) > CacheTTL || c.at.After(now.Add(maxClockSkew)) || !c.passkeyBoundLocked(user, root) {
		return errMeshSigner
	}
	return nil
}
