package directory

import (
	"fmt"
	"log/slog"
	"maps"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ConflictHead is the head recorded for a device key whose verified revocations disagree about the head at one chain
// length. An empty head matches no canonical chain, so every link the key signed up to that length is refused, on every
// fork. That is the restrictive reading: the daemon cannot tell which head is canonical, so it trusts neither.
const ConflictHead = ""

// SnapshotRevocation is one device-key revocation in Portal's signed snapshot (revocations). Only an entry with an
// envelope that verifies counts. An entry without one is ignored and logged once (H-3): a plain position is not a
// revocation, whichever source it came from.
type SnapshotRevocation struct {
	KeyID    string           `json:"keyId"`
	ChainSeq uint64           `json:"chainSeq"`
	HeadHash string           `json:"headHash"`
	Envelope *policy.Envelope `json:"envelope,omitempty"`
}

// snapshotRevocations returns the signed documents of Portal's snapshot revocations and the entries without one, which
// the caller reports through noteUnsignedLocked.
func snapshotRevocations(revs []SnapshotRevocation) ([]policy.Envelope, []SnapshotRevocation) {
	var signed []policy.Envelope
	var unsigned []SnapshotRevocation
	for _, r := range revs {
		if r.Envelope == nil {
			unsigned = append(unsigned, r)
			continue
		}
		signed = append(signed, *r.Envelope)
	}
	return signed, unsigned
}

// NoteUnsigned logs, once per distinct position, a revocation that arrived without a verifying document from source
// ("relay"). Such an entry is ignored: it is not a revocation.
func (c *Cache) NoteUnsigned(source, keyID string, seq uint64, head string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.noteUnsignedLocked(source, keyID, seq, head)
}

// noteUnsignedLocked is NoteUnsigned for a caller that holds c.mu.
func (c *Cache) noteUnsignedLocked(source, keyID string, seq uint64, head string) {
	key := fmt.Sprintf("%s|%s|%d|%s", source, keyID, seq, head)
	if c.warned == nil {
		c.warned = map[string]bool{}
	}
	if c.warned[key] {
		return
	}
	c.warned[key] = true
	c.logger().Warn("revocation ignored: no signed document", "source", source, "keyId", keyID, "chainSeq", seq)
}

// rosterHistoryLocked returns the state of every version of the accepted roster chain, version 1 first. The admin path of a
// revocation that names an earlier version is checked against its version's administrators, so this is what the verifier
// needs beside the current state. The chain is replayed from the pinned genesis when the accepted head changes; with no
// chain held (a state restored from an older file) the history is empty and only the current version is checked. The
// caller holds c.mu.
func (c *Cache) rosterHistoryLocked() []policy.RosterState {
	if !c.rosterOn() || c.good == nil || len(c.chain) == 0 {
		return nil
	}
	if c.history != nil && c.historyHead == c.good.Hash {
		return c.history
	}
	h, err := c.roster.verifier.ResolveRosterHistory(c.roster.genesis, c.chain)
	if err != nil {
		c.logger().Warn("admin roster history not replayed", "error", err.Error())
		c.history, c.historyHead = nil, ""
		return nil
	}
	c.history, c.historyHead = h, c.good.Hash
	return h
}

func (c *Cache) logger() *slog.Logger {
	if c.roster.log != nil {
		return c.roster.log
	}
	return slog.Default()
}

// ResolveRevocations resolves the device-key revocations for device access. Its inputs are the signed documents of the
// relay batch and the held snapshot, and the positions this daemon persisted from documents it verified before. Nothing
// else counts: an unsigned position from any source is ignored (see NoteUnsigned). A document that does not verify is
// not counted, for any reason. userPins are the chains the machine policy pins, for the self path.
//
// Positions are merged by the minimum rule, so an input can lower a position and never raise one. Two verified documents
// for one key at one chain length with different heads are a conflict: the key is then revoked at that length with
// ConflictHead, which refuses every link it signed up to that length. The returned map is what policystore applies.
func (c *Cache) ResolveRevocations(signed []policy.Envelope, userPins []policy.SignerChain) (map[string]policy.RevokedKey, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var roster policy.RosterState
	if c.good != nil {
		roster = *c.good
	}
	history := c.rosterHistoryLocked()
	active := append(append([]policy.Envelope{}, c.snapSigned...), signed...)
	fed := make([]policy.UnsignedRevocation, 0, len(c.revs))
	for id, at := range c.revs {
		fed = append(fed, policy.UnsignedRevocation{KeyID: id, ChainSeq: at.ChainSeq, HeadHash: at.HeadHash})
	}
	v := c.roster.verifier
	set := v.ResolveRevocations(roster, history, userPins, active, fed)
	for _, r := range set.Rejected() {
		if r.Source == policy.SourceSigned {
			c.logger().Warn("key revocation not counted", "code", r.Code)
		}
	}
	base := set.ChainRevoked()

	// Conflicts: the verified documents, and the persisted positions, grouped by key and chain length.
	cands := map[string]map[uint64]map[string]bool{}
	note := func(id string, at policy.RevokedKey) {
		if cands[id] == nil {
			cands[id] = map[uint64]map[string]bool{}
		}
		if cands[id][at.ChainSeq] == nil {
			cands[id][at.ChainSeq] = map[string]bool{}
		}
		cands[id][at.ChainSeq][at.HeadHash] = true
	}
	for id, at := range c.revs {
		note(id, at)
	}
	for _, env := range active {
		doc, err := v.VerifyKeyRevocation(env, roster, history, userPins)
		if err != nil {
			continue
		}
		note(doc.KeyID, policy.RevokedKey{ChainSeq: doc.RevokedAtChainSeq, HeadHash: doc.RevokedAtHeadHash})
	}
	conflicts := maps.Clone(c.conflicts)
	if conflicts == nil {
		conflicts = map[string]uint64{}
	}
	for id, n := range conflictsIn(cands) {
		if cur, ok := conflicts[id]; !ok || n < cur {
			conflicts[id] = n
			c.logger().Warn("key revocations conflict; the key is refused from that chain length", "keyId", id, "chainSeq", n)
		}
	}
	final := applyConflicts(base, conflicts)

	revs := maps.Clone(c.revs)
	if revs == nil {
		revs = map[string]policy.RevokedKey{}
	}
	for id, at := range base {
		if cur, ok := revs[id]; !ok || lowerPosition(at, cur) {
			revs[id] = at
		}
	}
	if c.path != "" {
		if err := c.saveLocked(c.mark, c.good, c.chain, c.floor, revs, conflicts); err != nil {
			return final, err
		}
	}
	c.revs, c.conflicts = revs, conflicts
	return final, nil
}

// conflictsIn returns, per device key, the lowest chain length at which its candidate positions name more than one head.
// cands maps key, then chain length, then head.
func conflictsIn(cands map[string]map[uint64]map[string]bool) map[string]uint64 {
	out := map[string]uint64{}
	for id, byLen := range cands {
		for n, heads := range byLen {
			if len(heads) < 2 {
				continue
			}
			if cur, ok := out[id]; !ok || n < cur {
				out[id] = n
			}
		}
	}
	return out
}

// applyConflicts returns the positions policystore applies: base, with each conflicted key revoked at its conflict
// length and ConflictHead wherever the conflict is not later than the base position.
func applyConflicts(base map[string]policy.RevokedKey, conflicts map[string]uint64) map[string]policy.RevokedKey {
	final := maps.Clone(base)
	if final == nil {
		final = map[string]policy.RevokedKey{}
	}
	for id, n := range conflicts {
		if at, ok := final[id]; !ok || at.ChainSeq >= n {
			final[id] = policy.RevokedKey{ChainSeq: n, HeadHash: ConflictHead}
		}
	}
	return final
}

// lowerPosition reports whether a is an earlier revocation position than b (the shorter chain, then the smaller head,
// as policystore applies them).
func lowerPosition(a, b policy.RevokedKey) bool {
	return a.ChainSeq < b.ChainSeq || (a.ChainSeq == b.ChainSeq && a.HeadHash < b.HeadHash)
}
