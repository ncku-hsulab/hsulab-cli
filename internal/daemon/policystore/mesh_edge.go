//go:build connect2

package policystore

import (
	"encoding/json"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
)

type edgeVerifier interface {
	VerifyMeshEdge(directory.MeshSignerProof, string, time.Time) (policy.PinnedKey, time.Time, error)
}

// MeshEdge returns only a Portal-attested service identity. The controller
// separately checks the machine's current signed grants and key possession.
func (s *Store) MeshEdge(e *controlv1.MeshEdge, now time.Time) (policy.PinnedKey, time.Time, error) {
	s.mu.Lock()
	v, ok := s.dir.(edgeVerifier)
	installed := s.doc != nil && !s.removed
	s.mu.Unlock()
	var proof directory.MeshSignerProof
	if !ok || !installed || json.Unmarshal(e.GetSignerProof(), &proof) != nil {
		return policy.PinnedKey{}, time.Time{}, errMeshTrust
	}
	return v.VerifyMeshEdge(proof, e.GetKind(), now)
}
