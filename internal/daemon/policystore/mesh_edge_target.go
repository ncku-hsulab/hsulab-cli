//go:build connect2

package policystore

import (
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
)

// VerifyEdgeTarget authenticates the exact machine named by an outbound
// service hint. The caller still checks route scope and current machine and
// grant revocations. Reverify when either the directory or the Portal
// attestation expires. A card alone cannot authorize a connection.
func VerifyEdgeTarget(m *controlv1.MeshNeighbor, localKey string, dir *directory.Cache, verifier policy.Verifier, now time.Time) (docs.Card, policy.PinnedKey, time.Time, error) {
	if dir == nil || !m.GetDial() || m.GetReciprocal() || m.GetMachineId() == "" {
		return docs.Card{}, policy.PinnedKey{}, time.Time{}, errMeshTrust
	}
	until, ok := dir.FreshUntil()
	if !ok || !now.Before(until) {
		return docs.Card{}, policy.PinnedKey{}, time.Time{}, errMeshTrust
	}
	n, err := verifyMeshCard(m, localKey, dir, verifier, now)
	if err != nil || n.card.Machine != m.MachineId {
		return docs.Card{}, policy.PinnedKey{}, time.Time{}, errMeshTrust
	}
	if n.until.Before(until) {
		until = n.until
	}
	return n.card, n.pin, until, nil
}
