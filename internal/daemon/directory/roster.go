package directory

import (
	"log/slog"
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
	// ReasonRosterRollback: the snapshot's roster is shorter than the highest accepted one, or differs at that version.
	ReasonRosterRollback = "roster_rollback"
	// ReasonRosterInvalid: the roster does not verify from the pinned genesis. The last good state stays in force.
	ReasonRosterInvalid = "roster_invalid"
	// ReasonRosterMissing: a genesis is pinned, but no roster has ever been accepted, so there are no administrators.
	ReasonRosterMissing = "roster_missing"
)

// rosterConfig is the pinned genesis and the inputs needed to verify the roster in each snapshot.
type rosterConfig struct {
	genesis  string
	verifier policy.Verifier
	revoked  func() map[string]policy.RevokedKey
	log      *slog.Logger
}

// SetAdminRoster turns on the signed administrator roster for genesis (a hash, usually AdminRosterGenesis). It must be
// called before snapshots arrive. revoked returns the revoked device keys this daemon knows (checked by the verifier),
// and log receives the stable refusal reasons. An empty genesis leaves the legacy rule in force.
func (c *Cache) SetAdminRoster(genesis string, v policy.Verifier, revoked func() map[string]policy.RevokedKey, log *slog.Logger) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if log == nil {
		log = slog.Default()
	}
	c.roster = rosterConfig{genesis: genesis, verifier: v, revoked: revoked, log: log}
}

// rosterOn reports whether administrators come from the signed roster.
func (c *Cache) rosterOn() bool { return c.roster.genesis != "" }

// evaluateRosterLocked returns the roster state that the snapshot's envelopes establish, or nil when they are refused
// (the reason is logged and the held state stays in force). With no state held, the chain is replayed from the pinned
// genesis. With a state held, only the versions after it are checked: the envelope at its version must still hash to
// the held hash, so a shorter or forked roster is refused. The caller holds c.mu.
func (c *Cache) evaluateRosterLocked(envs []policy.Envelope, now time.Time) *policy.RosterState {
	log := c.roster.log
	var revoked map[string]policy.RevokedKey
	if c.roster.revoked != nil {
		revoked = c.roster.revoked()
	}
	v := c.roster.verifier
	if c.good == nil {
		if len(envs) == 0 {
			log.Warn("admin roster refused", "reason", ReasonRosterMissing)
			return nil
		}
		state, err := v.VerifyRosterChain(c.roster.genesis, envs, revoked, now)
		if err != nil {
			log.Warn("admin roster refused", "reason", ReasonRosterInvalid, "detail", policy.CodeOf(err))
			return nil
		}
		return &state
	}
	held := c.good
	if uint64(len(envs)) < held.Version {
		log.Warn("admin roster refused", "reason", ReasonRosterRollback, "detail", "roster shorter than the highest accepted")
		return nil
	}
	at, err := policy.RosterHash(envs[held.Version-1])
	if err != nil || at != held.Hash {
		log.Warn("admin roster refused", "reason", ReasonRosterRollback, "detail", "roster differs at the highest accepted version")
		return nil
	}
	state := *held
	for _, env := range envs[held.Version:] {
		if state, err = v.AcceptRoster(state, env, revoked, now); err != nil {
			log.Warn("admin roster refused", "reason", ReasonRosterInvalid, "detail", policy.CodeOf(err))
			return nil
		}
	}
	return &state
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
// that user, and in the same fresh snapshot the user is ACTIVE, not automation, and still holds rootKeyID as a Passkey. Without a roster, the legacy
// rule applies: the directory flag, for an ACTIVE user, with rootKeyID bound as one of their Passkeys.
func (c *Cache) IsAdmin(userID, rootKeyID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.freshLocked() {
		return false
	}
	u := c.userLocked(userID)
	if u == nil || u.Status != "ACTIVE" {
		return false
	}
	if c.rosterOn() {
		return c.good != nil && rootKeyID != "" && c.good.IsAdmin(userID, rootKeyID) && !u.Automation &&
			containsString(u.PasskeyKeyIDs, rootKeyID)
	}
	return u.Admin && rootKeyID != "" && containsString(u.PasskeyKeyIDs, rootKeyID)
}

// AdminChains lists the administrators of a fresh snapshot with the chain each one must log in through, and when the
// list stops being fresh. With the roster in force the chains are the last good roster's, restricted to users who are
// ACTIVE, not automation, and still holding the chain root as a Passkey in this snapshot. Without a roster the chain root is empty, as the legacy rule does not pin one.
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
				if u != nil && u.Status == "ACTIVE" && !u.Automation && containsString(u.PasskeyKeyIDs, sc.RootKeyID) {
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
