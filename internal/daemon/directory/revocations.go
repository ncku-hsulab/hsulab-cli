package directory

import (
	"maps"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// SnapshotRevocation is one device-key revocation in Portal's signed snapshot (revocations). Envelope, when present, is
// the hsulab.key-revocation/1 document; without it, or when it does not verify, the position is taken as served. Portal
// signs the whole body, so a relay cannot drop these entries: it can only add to them.
type SnapshotRevocation struct {
	KeyID    string           `json:"keyId"`
	ChainSeq uint64           `json:"chainSeq"`
	HeadHash string           `json:"headHash"`
	Envelope *policy.Envelope `json:"envelope,omitempty"`
}

// SignedRevocation is a device-key revocation document with the position it falls back to. The document counts when it
// verifies. When it does not, for any reason, Fallback is counted as an unsigned position instead: a revocation only
// removes trust, so a refused document still stops the key at the position it names, as served.
type SignedRevocation struct {
	Envelope policy.Envelope
	Fallback policy.UnsignedRevocation
}

// snapshotRevocations splits Portal's snapshot revocations into documents and plain positions.
func snapshotRevocations(revs []SnapshotRevocation) ([]SignedRevocation, []policy.UnsignedRevocation) {
	var signed []SignedRevocation
	var unsigned []policy.UnsignedRevocation
	for _, r := range revs {
		pos := policy.UnsignedRevocation{KeyID: r.KeyID, ChainSeq: r.ChainSeq, HeadHash: r.HeadHash}
		if r.Envelope == nil {
			unsigned = append(unsigned, pos)
			continue
		}
		signed = append(signed, SignedRevocation{Envelope: *r.Envelope, Fallback: pos})
	}
	return signed, unsigned
}

// ResolveRevocations resolves the device-key revocations for device access. Its inputs are the relay's batch (signed
// documents with their fallback positions, and plain positions), the held snapshot's revocations, and every position
// persisted earlier. userPins are the chains the machine policy pins, for the self path. Each key keeps the lowest
// position any input establishes, so an input can lower a position and never raise one, and a restarted daemon keeps
// them.
//
// A document that does not verify is retried as its fallback position: the loop drops it from the signed inputs and
// re-resolves, until no document is refused. The returned set is the result; callers apply its ChainRevoked positions
// to the policy store. A persistence failure is returned, and the positions stay as they were.
func (c *Cache) ResolveRevocations(signed []SignedRevocation, unsigned []policy.UnsignedRevocation, userPins []policy.SignerChain) (policy.RevocationSet, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var roster policy.RosterState
	if c.good != nil {
		roster = *c.good
	}
	active := append(append([]SignedRevocation{}, c.snapSigned...), signed...)
	fed := make([]policy.UnsignedRevocation, 0, len(c.revs)+len(c.snapUnsigned)+len(unsigned))
	for id, at := range c.revs {
		fed = append(fed, policy.UnsignedRevocation{KeyID: id, ChainSeq: at.ChainSeq, HeadHash: at.HeadHash})
	}
	fed = append(fed, c.snapUnsigned...)
	fed = append(fed, unsigned...)
	var set policy.RevocationSet
	for {
		envs := make([]policy.Envelope, len(active))
		for i, s := range active {
			envs[i] = s.Envelope
		}
		set = c.roster.verifier.ResolveRevocations(roster, userPins, envs, fed)
		refused := map[int]bool{}
		for _, r := range set.Rejected() {
			if r.Source != policy.SourceSigned {
				continue
			}
			refused[r.Index] = true
			c.roster.log.Warn("key revocation not counted", "code", r.Code, "fallback", "unsigned position")
			fed = append(fed, active[r.Index].Fallback)
		}
		if len(refused) == 0 {
			break
		}
		var kept []SignedRevocation
		for i, s := range active {
			if !refused[i] {
				kept = append(kept, s)
			}
		}
		active = kept
	}
	revs := maps.Clone(c.revs)
	if revs == nil {
		revs = map[string]policy.RevokedKey{}
	}
	for id, at := range set.ChainRevoked() {
		if cur, ok := revs[id]; !ok || lowerPosition(at, cur) {
			revs[id] = at
		}
	}
	if c.path != "" {
		if err := c.saveLocked(c.mark, c.good, c.chain, c.floor, revs); err != nil {
			return set, err
		}
	}
	c.revs = revs
	return set, nil
}

// lowerPosition reports whether a is an earlier revocation position than b (the shorter chain, then the smaller head,
// as policystore applies them).
func lowerPosition(a, b policy.RevokedKey) bool {
	return a.ChainSeq < b.ChainSeq || (a.ChainSeq == b.ChainSeq && a.HeadHash < b.HeadHash)
}
