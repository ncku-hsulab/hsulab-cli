package directory

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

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
	c.warnOnceLocked(fmt.Sprintf("%s|%s|%d|%s", source, keyID, seq, head),
		"revocation ignored: no signed document", "source", source, "keyId", keyID, "chainSeq", seq)
}

// warnOnceLocked logs a warning about the revocation named by key, once. The caller holds c.mu.
func (c *Cache) warnOnceLocked(key, msg string, args ...any) {
	if c.warned == nil {
		c.warned = map[string]bool{}
	}
	if c.warned[key] {
		return
	}
	c.warned[key] = true
	c.logger().Warn(msg, args...)
}

func (c *Cache) logger() *slog.Logger {
	if c.log != nil {
		return c.log
	}
	return slog.Default()
}

// adminSetLocked returns the administrator set of the held snapshot for the administrator path of a revocation: the
// user IDs, and the chains each one signs through. A revocation only lowers access, so a stale snapshot still counts.
// The caller holds c.mu.
func (c *Cache) adminSetLocked() (map[string]bool, []policy.SignerChain) {
	chains := c.adminChainsLocked()
	ids := make(map[string]bool, len(chains))
	for _, sc := range chains {
		ids[sc.UserID] = true
	}
	return ids, chains
}

// conflictPlaceholder stands in for the head of a held position in conflict (an empty head) when it is fed to the
// protocol resolver, which needs a well-formed head. Only its chain length matters there: it bounds the revoked signer
// rule.
var conflictPlaceholder = policy.EncodeBase64URL(make([]byte, 32))

// VerifyRevocations returns the device-key revocation documents that count: the signed documents of the relay batch and
// of the held snapshot that verify (policy.Verifier.ResolveRevocations). Nothing else counts: an unsigned position from
// any source is ignored (see NoteUnsigned). userPins are the chains the machine policy pins, for the self path; the
// administrator path uses the administrators of the held snapshot. held is the daemon's revocation table
// (policystore), so a document signed by a key the daemon already revoked is refused by the protocol's signer rule.
//
// Every document that counts is returned, two for one key included: the caller's table decides between them
// (policystore.ApplyDeviceKeyRevocations).
func (c *Cache) VerifyRevocations(signed []policy.Envelope, userPins []policy.SignerChain, held policy.Revocations) []policy.KeyRevocation {
	c.mu.Lock()
	defer c.mu.Unlock()
	admins, adminPins := c.adminSetLocked()
	pins := append(slices.Clone(userPins), adminPins...)
	docs := append(slices.Clone(c.snapSigned), signed...)
	var fed []policy.UnsignedRevocation
	for user, keys := range held {
		for id, at := range keys {
			head := at.HeadHash
			if head == "" {
				head = conflictPlaceholder
			}
			fed = append(fed, policy.UnsignedRevocation{UserID: user, KeyID: id, ChainSeq: at.ChainSeq, HeadHash: head})
		}
	}
	set := c.verifier.ResolveRevocations(admins, pins, docs, fed)
	refused := map[int]bool{}
	for _, r := range set.Rejected() {
		if r.Source == policy.SourceSigned {
			refused[r.Index] = true
			// The relay sends every member's documents on each connection, also of members this daemon cannot check.
			c.warnOnceLocked("signed|"+policy.HashBase64URL([]byte(docs[r.Index].Payload)), "key revocation not counted", "code", r.Code)
		}
	}
	var out []policy.KeyRevocation
	for i, env := range docs {
		if refused[i] {
			continue
		}
		// The document verified, so its payload decodes.
		raw, err := policy.DecodeBase64URL(env.Payload)
		if err != nil {
			continue
		}
		var doc policy.KeyRevocation
		if err := json.Unmarshal(raw, &doc); err != nil {
			continue
		}
		out = append(out, doc)
	}
	return out
}
