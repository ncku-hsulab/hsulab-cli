package directory

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// AdminRosterGenesis is the pinned hash of the administrator roster's version 1 (policy.RosterHash of its envelope).
// Set it in a release, after the genesis has been signed in production. While it is empty, administrators come from
// the directory's users[].admin flag as before. It is a source constant, not a build flag: it anchors who may be an
// administrator, so a build option must not change it.
const AdminRosterGenesis = ""

// Stable reason codes for an admin roster that is not used. They are logged, never shown to peers.
const (
	// ReasonRosterRollback: the copy's roster is shorter than the highest accepted one, or differs at that version.
	ReasonRosterRollback = "roster_rollback"
	// ReasonRosterInvalid: the roster does not verify from the pinned genesis. The last good state stays in force.
	ReasonRosterInvalid = "roster_invalid"
	// ReasonRosterMissing: a genesis is pinned, but no roster has ever been accepted, so there are no administrators.
	ReasonRosterMissing = "roster_missing"
	// ReasonRosterConflict: two valid roster chains disagree at a version (an equivocation). Nothing is advanced: the
	// state held stays in force until the copies agree again. Logged once per version and hash set.
	ReasonRosterConflict = "roster_conflict"
)

// rosterConfig is the pinned genesis and the verifier the roster and the device-access revocations are checked with.
type rosterConfig struct {
	genesis  string
	verifier policy.Verifier
	log      *slog.Logger
}

// SetAdminRoster turns on the signed administrator roster for genesis (a hash, usually AdminRosterGenesis). It must be
// called before snapshots arrive. v verifies the roster and the revocations, and log receives the stable refusal
// reasons. An empty genesis leaves the legacy rule in force.
//
// A roster chain persisted by an earlier run is replayed from the pinned genesis here, before any source is read. If it
// no longer verifies, it is dropped and logged; the next valid copy from a source then starts from the genesis again.
func (c *Cache) SetAdminRoster(genesis string, v policy.Verifier, log *slog.Logger) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if log == nil {
		log = slog.Default()
	}
	c.roster = rosterConfig{genesis: genesis, verifier: v, log: log}
	if genesis == "" || len(c.chain) == 0 {
		return
	}
	state, err := v.ResolveRoster(genesis, c.chain)
	if err != nil {
		// Fail closed: no administrators until a source supplies a chain that reaches the floor (checkChainLocked).
		log.Error("admin roster refused", "reason", ReasonRosterInvalid, "detail", policy.CodeOf(err), "source", "persisted")
		c.good, c.chain = nil, nil
		return
	}
	c.good, c.floor = &state, &rosterFloor{Version: state.Version, Hash: state.Hash}
}

// rosterOn reports whether administrators come from the signed roster.
func (c *Cache) rosterOn() bool { return c.roster.genesis != "" }

// Roster states reported by Cache.RosterInfo.
const (
	// RosterVerified: the roster is pinned and an accepted version is in force.
	RosterVerified = "verified"
	// RosterLegacy: no genesis is pinned, so the directory flag decides administrators.
	RosterLegacy = "legacy"
	// RosterInvalid: the roster is pinned, but no version has been accepted, so there are no roster administrators.
	RosterInvalid = "invalid"
	// RosterConflict: the roster copies disagree (see rosterConflict). The state held, if any, stays in force.
	RosterConflict = "conflict"
)

// RosterInfo is the administrator roster state. Version and Hash are the held version and its envelope hash, the state
// kept in force; both are zero when no version is held (RosterInvalid, and RosterConflict without one).
type RosterInfo struct {
	State   string
	Version uint64
	Hash    string
}

// RosterInfo reports the roster state the cache holds now.
func (c *Cache) RosterInfo() RosterInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.rosterOn() {
		return RosterInfo{State: RosterLegacy}
	}
	if c.conflict != nil {
		info := RosterInfo{State: RosterConflict}
		if c.good != nil {
			info.Version, info.Hash = c.good.Version, c.good.Hash
		}
		return info
	}
	if c.good == nil {
		return RosterInfo{State: RosterInvalid}
	}
	return RosterInfo{State: RosterVerified, Version: c.good.Version, Hash: c.good.Hash}
}

// SetRelayRoster records the administrator roster chain the relay sent (AdminRoster on each Welcome and each new
// version): every version's envelope JSON, ascending from the genesis. The chain is not trusted as sent: it is verified
// like the snapshot's copy, and the longest chain that verifies wins.
func (c *Cache) SetRelayRoster(versions [][]byte) error {
	envs := make([]policy.Envelope, 0, len(versions))
	for i, raw := range versions {
		var e policy.Envelope
		if err := json.Unmarshal(raw, &e); err != nil {
			return fmt.Errorf("directory: relay roster version %d: %w", i+1, err)
		}
		envs = append(envs, e)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.relayEnvs = envs
	c.reevaluateRosterLocked()
	return nil
}

// reevaluateRosterLocked checks the held roster again after the relay's copy changed. When the result advances, it is
// held and persisted. The caller holds c.mu.
func (c *Cache) reevaluateRosterLocked() {
	if !c.rosterOn() {
		return
	}
	var snap []policy.Envelope
	if c.have {
		snap = c.snap.AdminRoster
	}
	good, chain, conflict := c.evaluateRosterLocked(snap)
	c.conflict = conflict
	if good == nil || (c.good != nil && good.Version == c.good.Version && good.Hash == c.good.Hash) {
		return
	}
	floor := c.floorFor(good)
	if c.path != "" {
		if err := c.saveLocked(c.mark, good, chain, floor, c.revs, c.conflicts); err != nil {
			c.roster.log.Warn("admin roster not persisted", "error", err.Error())
			return
		}
	}
	c.good, c.chain, c.floor = good, chain, floor
}

// rosterConflict is a fork the roster copies disagree on. Version is where the valid chains diverge, and Hashes are the
// distinct envelope hashes found there, sorted.
type rosterConflict struct {
	Version uint64
	Hashes  []string
}

// newRosterConflict returns the conflict at version with the distinct sorted hashes.
func newRosterConflict(version uint64, hashes ...string) *rosterConflict {
	h := slices.Clone(hashes)
	slices.Sort(h)
	return &rosterConflict{Version: version, Hashes: slices.Compact(h)}
}

// evaluateRosterLocked returns the roster state the available copies establish, the chain that proves it, and the
// conflict between them. The copies are the snapshot's and the relay's; each is checked on its own, and the one reaching
// the highest version wins. Two valid chains that disagree at a version they both hold are an equivocation (a conflict):
// then nothing is advanced, and the caller keeps the state it holds. The caller holds c.mu.
func (c *Cache) evaluateRosterLocked(snap []policy.Envelope) (*policy.RosterState, []policy.Envelope, *rosterConflict) {
	relay := c.relayEnvs
	if len(snap) == 0 && len(relay) == 0 {
		if c.good == nil {
			c.roster.log.Warn("admin roster refused", "reason", ReasonRosterMissing)
		} else {
			c.roster.log.Warn("admin roster refused", "reason", ReasonRosterRollback, "detail", "roster removed from every copy")
		}
		return nil, nil, nil
	}
	type accepted struct {
		state *policy.RosterState
		chain []policy.Envelope
	}
	var acc []accepted
	var conflicts []*rosterConflict
	for _, envs := range [][]policy.Envelope{snap, relay} {
		if len(envs) == 0 {
			continue
		}
		state, conflict := c.checkChainLocked(envs)
		if conflict != nil {
			conflicts = append(conflicts, conflict)
			continue
		}
		if state != nil {
			acc = append(acc, accepted{state: state, chain: envs[:state.Version]})
		}
	}
	// Both accepted copies were checked against the held state, so they agree up to it. They must also agree at the lower
	// of their heads; the hash links then carry the agreement down to the genesis.
	if len(acc) == 2 {
		lo := min(acc[0].state.Version, acc[1].state.Version)
		// Each chain was verified above, so its envelopes hash.
		a, _ := policy.RosterHash(acc[0].chain[lo-1])
		b, _ := policy.RosterHash(acc[1].chain[lo-1])
		if a != b {
			conflicts = append(conflicts, newRosterConflict(lo, a, b))
		}
	}
	if len(conflicts) > 0 {
		for _, conflict := range conflicts {
			c.logConflictLocked(conflict)
		}
		return nil, nil, conflicts[0]
	}
	var best *accepted
	for i := range acc {
		if best == nil || acc[i].state.Version > best.state.Version {
			best = &acc[i]
		}
	}
	if best == nil {
		return nil, nil, nil
	}
	return best.state, best.chain, nil
}

// logConflictLocked logs a conflict as an ERROR, once per version and hash set. The caller holds c.mu.
func (c *Cache) logConflictLocked(conflict *rosterConflict) {
	hashes := strings.Join(conflict.Hashes, ",")
	key := fmt.Sprintf("%d|%s", conflict.Version, hashes)
	if c.conflictLogged[key] {
		return
	}
	if c.conflictLogged == nil {
		c.conflictLogged = map[string]bool{}
	}
	c.conflictLogged[key] = true
	c.roster.log.Error("admin roster conflict", "reason", ReasonRosterConflict, "version", conflict.Version, "hashes", hashes)
}

// checkChainLocked verifies one copy of the roster against the state held. With no state held it replays from the pinned
// genesis, and when a floor is held (a roster was accepted before, but its persisted chain no longer verifies) the copy
// must reach the floor with the same hash first. With a state held, a copy that is a prefix of the held chain is a
// rollback, a copy that extends it is checked only from the held version on, and a copy that disagrees with the held
// chain is a fork: it is verified from the genesis on its own, and a valid fork is a conflict. It returns the state the
// copy establishes, or the conflict it shows, or neither after logging the refusal. The caller holds c.mu.
func (c *Cache) checkChainLocked(envs []policy.Envelope) (*policy.RosterState, *rosterConflict) {
	log := c.roster.log
	v := c.roster.verifier
	if c.good == nil {
		if f := c.floor; f != nil {
			if uint64(len(envs)) < f.Version {
				log.Warn("admin roster refused", "reason", ReasonRosterRollback, "detail", "roster shorter than the highest accepted")
				return nil, nil
			}
			at, err := policy.RosterHash(envs[f.Version-1])
			if err != nil {
				log.Warn("admin roster refused", "reason", ReasonRosterInvalid, "detail", policy.CodeOf(err))
				return nil, nil
			}
			if at != f.Hash {
				return nil, c.divergeLocked(envs, f.Version, f.Hash)
			}
		}
		state, err := v.ResolveRoster(c.roster.genesis, envs)
		if err != nil {
			log.Warn("admin roster refused", "reason", ReasonRosterInvalid, "detail", policy.CodeOf(err))
			return nil, nil
		}
		return &state, nil
	}
	held := c.good
	n := uint64(len(envs))
	if n < held.Version {
		at, err := policy.RosterHash(envs[n-1])
		if err != nil {
			log.Warn("admin roster refused", "reason", ReasonRosterInvalid, "detail", policy.CodeOf(err))
			return nil, nil
		}
		if known, ok := c.heldHashLocked(n); ok && known != at {
			return nil, c.divergeLocked(envs, n, known)
		}
		log.Warn("admin roster refused", "reason", ReasonRosterRollback, "detail", "roster shorter than the highest accepted")
		return nil, nil
	}
	at, err := policy.RosterHash(envs[held.Version-1])
	if err != nil {
		log.Warn("admin roster refused", "reason", ReasonRosterInvalid, "detail", policy.CodeOf(err))
		return nil, nil
	}
	if at != held.Hash {
		return nil, c.divergeLocked(envs, held.Version, held.Hash)
	}
	state := *held
	for _, env := range envs[held.Version:] {
		if state, err = v.AcceptRoster(state, env); err != nil {
			log.Warn("admin roster refused", "reason", ReasonRosterInvalid, "detail", policy.CodeOf(err))
			return nil, nil
		}
	}
	return &state, nil
}

// heldHashLocked returns the envelope hash of the held chain at version n, when that chain is held in full. The caller
// holds c.mu.
func (c *Cache) heldHashLocked(n uint64) (string, bool) {
	if n == 0 || uint64(len(c.chain)) < n {
		return "", false
	}
	h, err := policy.RosterHash(c.chain[n-1])
	if err != nil {
		return "", false
	}
	return h, true
}

// divergeLocked handles a copy whose envelope at version d is not the accepted one (heldHash). A copy that verifies from
// the genesis on its own is an equivocation: its hash and the accepted one are the conflict. A copy that does not verify
// is refused as a rollback. The caller holds c.mu.
func (c *Cache) divergeLocked(envs []policy.Envelope, d uint64, heldHash string) *rosterConflict {
	if _, err := c.roster.verifier.ResolveRoster(c.roster.genesis, envs); err != nil {
		c.roster.log.Warn("admin roster refused", "reason", ReasonRosterRollback, "detail", "roster differs at the highest accepted version")
		return nil
	}
	// The copy verified from the genesis, so its envelopes hash.
	at, _ := policy.RosterHash(envs[d-1])
	return newRosterConflict(d, heldHash, at)
}

// revokedLocked reports whether a verified revocation (or a conflict) covers the device key keyID at any chain length. A
// revoked administrator root loses the administrator rule at once (H-8). The caller holds c.mu.
func (c *Cache) revokedLocked(keyID string) bool {
	if _, ok := c.revs[keyID]; ok {
		return true
	}
	_, ok := c.conflicts[keyID]
	return ok
}

// userLocked returns the snapshot's account with that ID, or nil. The caller holds c.mu.
func (c *Cache) userLocked(userID string) *User {
	for i := range c.snap.Users {
		if c.snap.Users[i].ID == userID {
			return &c.snap.Users[i]
		}
	}
	return nil
}

// freshLocked reports whether a snapshot is held and inside CacheTTL. The caller holds c.mu.
func (c *Cache) freshLocked() bool {
	return c.have && c.now().Sub(c.at) <= CacheTTL
}

// IsAdmin is the one administrator rule (policystore uses it for requesters, lab signers and the principals index).
// With the roster in force, userID is an administrator only when the last good roster names the chain rootKeyID of
// that user, and in the same fresh snapshot the user is ACTIVE, not automation, and still holds rootKeyID as a Passkey.
// Without a roster, the legacy rule applies: the directory flag, for an ACTIVE user, with rootKeyID bound as one of
// their Passkeys.
func (c *Cache) IsAdmin(userID, rootKeyID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.freshLocked() {
		return false
	}
	u := c.userLocked(userID)
	if u == nil || u.Status != "ACTIVE" || !c.chainRootAllowedLocked(userID, rootKeyID) {
		return false
	}
	if c.rosterOn() {
		return c.good != nil && rootKeyID != "" && c.good.IsAdmin(userID, rootKeyID) && !u.Automation &&
			containsString(u.PasskeyKeyIDs, rootKeyID) && !c.revokedLocked(rootKeyID)
	}
	return u.Admin && rootKeyID != "" && containsString(u.PasskeyKeyIDs, rootKeyID)
}

// AdminChains lists the administrators of a fresh snapshot with the chain each one must log in through, and when the
// list stops being fresh. With the roster in force the chains are the last good roster's, restricted to users who are
// ACTIVE, not automation, and still holding the chain root as a Passkey in this snapshot. Without a roster the chain
// root is empty, as the legacy rule does not pin one.
func (c *Cache) AdminChains() ([]policy.SignerChain, time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.freshLocked() {
		return nil, time.Time{}, false
	}
	var out []policy.SignerChain
	if c.rosterOn() {
		if c.good != nil {
			for _, sc := range c.good.Admins {
				u := c.userLocked(sc.UserID)
				if u != nil && u.Status == "ACTIVE" && !u.Automation && containsString(u.PasskeyKeyIDs, sc.RootKeyID) && !c.revokedLocked(sc.RootKeyID) && c.chainRootAllowedLocked(sc.UserID, sc.RootKeyID) {
					out = append(out, sc)
				}
			}
		}
		return out, c.at.Add(CacheTTL), true
	}
	for _, u := range c.snap.Users {
		if u.Admin && u.Status == "ACTIVE" {
			out = append(out, policy.SignerChain{UserID: u.ID})
		}
	}
	return out, c.at.Add(CacheTTL), true
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
