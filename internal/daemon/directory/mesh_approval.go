package directory

import (
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

type labApprovalBody struct {
	meshSignerBody
	MachineID  string `json:"machineId"`
	Version    uint64 `json:"version"`
	PolicyHash string `json:"policyHash"`
	PublicKey  string `json:"publicKey"`
}

// VerifyLabApproval authenticates Portal's record of an individual LAB
// decision. A public card has only the policy hash, so its caller passes
// version zero. The returned key must verify that exact commitment.
func (keys *KeySet) VerifyLabApproval(proof MeshSignerProof, machine, hash string, version uint64, sig policy.Signature, now time.Time) (policy.PinnedKey, time.Time, error) {
	var none policy.PinnedKey
	if keys == nil || machine == "" {
		return none, time.Time{}, errMeshSigner
	}
	if err := keys.verifySignature(Proof(proof)); err != nil {
		return none, time.Time{}, err
	}
	var b labApprovalBody
	if err := json.Unmarshal([]byte(proof.Body), &b); err != nil {
		return none, time.Time{}, errMeshSigner
	}
	if b.Type != "hsulab.mesh-approval/1" || b.MachineID != machine || b.PolicyHash != hash || b.Version == 0 || (version != 0 && b.Version != version) {
		return none, time.Time{}, errMeshSigner
	}
	return verifyApprovalKey(proof, b, b.meshSignerBody, b.PublicKey, hash, sig, now)
}

type groupApprovalBody struct {
	meshSignerBody
	GroupID   string `json:"groupId"`
	Version   uint64 `json:"version"`
	GroupHash string `json:"groupHash"`
	PublicKey string `json:"publicKey"`
}

// VerifyGroupApproval checks a short-lived Portal attestation for the
// current group commitment. Never use the key for another revision.
func (c *Cache) VerifyGroupApproval(proof MeshSignerProof, group, hash string, version uint64, sig policy.Signature, now time.Time) (policy.PinnedKey, time.Time, error) {
	c.mu.Lock()
	keys := c.streamKeys
	c.mu.Unlock()
	if keys == nil || group == "" || version == 0 {
		return policy.PinnedKey{}, time.Time{}, errMeshSigner
	}
	if err := keys.verifySignature(Proof(proof)); err != nil {
		return policy.PinnedKey{}, time.Time{}, err
	}
	var b groupApprovalBody
	if json.Unmarshal([]byte(proof.Body), &b) != nil || b.Type != "hsulab.mesh-group-approval/1" ||
		b.GroupID != group || b.GroupHash != hash || b.Version != version {
		return policy.PinnedKey{}, time.Time{}, errMeshSigner
	}
	return verifyApprovalKey(proof, b, b.meshSignerBody, b.PublicKey, hash, sig, now)
}

func verifyApprovalKey(proof MeshSignerProof, body any, b meshSignerBody, publicKey, hash string, sig policy.Signature, now time.Time) (policy.PinnedKey, time.Time, error) {
	var none policy.PinnedKey
	raw, err := jcs.Marshal(body)
	root := policy.SignerChain{UserID: b.UserID, RootKeyID: b.RootKeyID}
	if err != nil || string(raw) != proof.Body || b.ExpiresAt.Sub(b.IssuedAt.Time) != 10*time.Minute || now.Before(b.IssuedAt.Time) || !now.Before(b.ExpiresAt.Time) ||
		root.Validate() != nil || b.KeyID != sig.KeyID ||
		(sig.Type == policy.KeyTypeEd25519 && (sig.AuthenticatorData != "" || sig.ClientDataJSON != "" || sig.KeyID == b.RootKeyID)) {
		return none, time.Time{}, errMeshSigner
	}
	digest, err := policy.DecodeBase64URL(hash)
	if err != nil || len(digest) != sha256.Size || policy.EncodeBase64URL(digest) != hash {
		return none, time.Time{}, errMeshSigner
	}
	key, err := policy.PinnedKeyFromRef(policy.SignerRef{Type: sig.Type, KeyID: b.KeyID, PublicKey: publicKey})
	if err != nil || policy.EncodeBase64URL(key.Public) != publicKey {
		return none, time.Time{}, errMeshSigner
	}
	return key, b.ExpiresAt.Time, nil
}

// VerifyLabApproval checks the historical decision against current Portal
// stream keys. The approving administrator need not still hold that role.
func (c *Cache) VerifyLabApproval(proof MeshSignerProof, machine, hash string, version uint64, sig policy.Signature, now time.Time) (policy.PinnedKey, time.Time, error) {
	c.mu.Lock()
	keys := c.streamKeys
	c.mu.Unlock()
	return keys.VerifyLabApproval(proof, machine, hash, version, sig, now)
}
