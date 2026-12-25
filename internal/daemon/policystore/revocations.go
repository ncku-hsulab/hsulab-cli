package policystore

import (
	"slices"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ConflictHead is the head recorded for a device key that verified revocations name with two different heads at one chain
// length. An empty head matches no chain, so every link the key signed up to that length is refused, on every fork: the
// daemon cannot tell which head is canonical, so it trusts neither.
const ConflictHead = ""

// ApplyDeviceKeyRevocations records verified key revocations (directory.Cache.VerifyRevocations) in the one revocation
// table of this daemon, which is persisted with the policy state. A revocation counts only for the member whose chain it
// names (PROTOCOL.md 12.35 rule 5). Each key of a member keeps one position by one rule:
//   - the first position seen for a key is recorded;
//   - a position with the same chain length and a different head, or any position of a key already in conflict, means
//     refuse: the key is recorded at the lower length with ConflictHead;
//   - otherwise the lower chain length is kept, so an input can lower a position but never raise it.
//
// The state is saved when a position changed.
func (s *Store) ApplyDeviceKeyRevocations(docs []policy.KeyRevocation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, d := range docs {
		at := policy.RevokedKey{ChainSeq: d.RevokedAtChainSeq, HeadHash: d.RevokedAtHeadHash}
		cur, held := s.state.RevokedKeys.Of(d.UserID)[d.KeyID]
		next := mergeRevocation(cur, held, at)
		if held && next == cur {
			continue
		}
		s.state = s.state.WithDeviceKeyRevocation(d.UserID, d.KeyID, next)
		changed = true
	}
	if !changed {
		return nil
	}
	return s.saveLocked()
}

// mergeRevocation is the rule of ApplyDeviceKeyRevocations for one key: cur is the recorded position (held reports
// whether there is one) and at the new one.
func mergeRevocation(cur policy.RevokedKey, held bool, at policy.RevokedKey) policy.RevokedKey {
	switch {
	case !held:
		return at
	case cur.HeadHash == ConflictHead || (cur.ChainSeq == at.ChainSeq && cur.HeadHash != at.HeadHash):
		return policy.RevokedKey{ChainSeq: min(cur.ChainSeq, at.ChainSeq), HeadHash: ConflictHead}
	case at.ChainSeq < cur.ChainSeq:
		return at
	}
	return cur
}

// RevokedKeys returns the revocation table for a decision about the keys of userIDs. The caller must not change it.
func (s *Store) RevokedKeys(userIDs ...string) policy.Revocations {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revokedLocked(userIDs...)
}

// revokedLocked is the one place that reads the revocation table: every decision about a key of userIDs asks it. The
// revocations of an old state file name no member, so they count for each of userIDs. The caller holds s.mu.
func (s *Store) revokedLocked(userIDs ...string) policy.Revocations {
	table := s.state.RevokedKeys
	for _, user := range userIDs {
		for id, at := range s.unnamedRevoked {
			cur, held := table.Of(user)[id]
			table = table.With(user, id, mergeRevocation(cur, held, at))
		}
	}
	return table
}

// keyRevokedLocked reports whether userID revoked one of keyIDs. The caller holds s.mu.
func (s *Store) keyRevokedLocked(userID string, keyIDs ...string) bool {
	table := s.revokedLocked(userID)
	return slices.ContainsFunc(keyIDs, func(id string) bool { return table.Has(userID, id) })
}

// usersOf returns the users of chains.
func usersOf(chains []policy.SignerChain) []string {
	users := make([]string, 0, len(chains))
	for _, c := range chains {
		users = append(users, c.UserID)
	}
	return users
}
