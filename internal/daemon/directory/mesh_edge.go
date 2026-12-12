//go:build connect2

package directory

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

type meshEdgeBody struct {
	Type      string           `json:"type"`
	Kind      string           `json:"kind"`
	PublicKey string           `json:"publicKey"`
	IssuedAt  policy.Timestamp `json:"issuedAt"`
	ExpiresAt policy.Timestamp `json:"expiresAt"`
}

var errMeshEdge = errors.New("directory: invalid mesh edge proof")

// VerifyMeshEdge pins the Portal-approved key for exactly one ingress kind.
// This attests the endpoint identity only. The caller still checks possession
// of the key and the destination's signed grant before allowing any traffic.
func (c *Cache) VerifyMeshEdge(proof MeshSignerProof, kind string, now time.Time) (policy.PinnedKey, time.Time, error) {
	c.mu.Lock()
	keys := c.streamKeys
	c.mu.Unlock()
	if keys == nil || (kind != "gateway" && kind != "web-terminal") {
		return policy.PinnedKey{}, time.Time{}, errMeshEdge
	}
	if err := keys.verifySignature(Proof(proof)); err != nil {
		return policy.PinnedKey{}, time.Time{}, err
	}
	var b meshEdgeBody
	if err := json.Unmarshal([]byte(proof.Body), &b); err != nil {
		return policy.PinnedKey{}, time.Time{}, errMeshEdge
	}
	raw, err := jcs.Marshal(b)
	if err != nil || string(raw) != proof.Body || b.Type != "hsulab.mesh-edge/1" || b.Kind != kind ||
		b.ExpiresAt.Sub(b.IssuedAt.Time) != 10*time.Minute || now.Before(b.IssuedAt.Time) || !now.Before(b.ExpiresAt.Time) {
		return policy.PinnedKey{}, time.Time{}, errMeshEdge
	}
	pub, err := policy.DecodeBase64URL(b.PublicKey)
	if err != nil || policy.EncodeBase64URL(pub) != b.PublicKey {
		return policy.PinnedKey{}, time.Time{}, errMeshEdge
	}
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		return policy.PinnedKey{}, time.Time{}, errMeshEdge
	}
	return pin, b.ExpiresAt.Time, nil
}
