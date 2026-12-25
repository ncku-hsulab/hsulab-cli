package sshd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// IndexOwnerTTL bounds how long an owner entry stays usable without a rewrite (M-3). The daemon rewrites the index on
// every change and on each refresh, so a live index stays valid; a stale one stops answering within this window.
const IndexOwnerTTL = 10 * time.Minute

// IndexVersion is the layout of the principals index. Version 2 adds the chain root of each entry,
// which the tunnel check compares; an older file is refused until the daemon rewrites it.
const IndexVersion = 2

// Reason codes printed by the principals helper. They reach the sshd log, never the peer.
const (
	ReasonActive         = "active"
	ReasonDisabled       = "portal_cert_disabled"
	ReasonUnknownGrant   = "unknown_grant"
	ReasonDeviceMismatch = "device_mismatch"
	ReasonExpired        = "expired"
	ReasonWrongAccount   = "wrong_account"
	ReasonBadKeyID       = "bad_key_id"
	ReasonDeviceRevoked  = "device_key_revoked"
)

// Index is what the principals helper may answer from. The daemon writes it from its verified
// policy after every change, so revocations and the reduction overlay are already applied: a grant
// that Authorize refuses is simply absent. The file is world-readable (sshd runs the helper as
// nobody) and contains only public policy facts.
type Index struct {
	Version   int    `json:"version"`
	MachineID string `json:"machineId"`
	// Enabled is false when Portal-certificate login is off or reduced; the helper then answers
	// nothing for every key.
	Enabled bool         `json:"enabled"`
	Entries []IndexEntry `json:"entries"`
	// RevokedDeviceKeys are device key IDs whose certificates are refused in every case, including
	// the owner's chain entries, which carry no device key of their own.
	RevokedDeviceKeys []string `json:"revokedDeviceKeys,omitempty"`
}

// IndexEntry is one grant (or owner chain) that may log in with a certificate, for the accounts
// that pass Authorize.
type IndexEntry struct {
	GrantID string `json:"grantId"`
	UserID  string `json:"userId"`
	// DeviceKeyID binds the entry to one device key ("sha256:..."). Empty means any device of the
	// grantee's chain, as permanent shares allow.
	DeviceKeyID string `json:"deviceKeyId,omitempty"`
	// RootKeyID is the chain root the entry's login must come through: the grantee's chain root for a user grant,
	// the signer's root for the owner, the administrator's current chain root from the directory.
	RootKeyID string   `json:"rootKeyId,omitempty"`
	Accounts  []string `json:"accounts"`
	// ValidBefore is the grant's expiry (RFC 3339, UTC). Empty means no expiry.
	ValidBefore string `json:"validBefore,omitempty"`
}

// BuildIndex derives the index from the verified policy at now. It is pure given the policy
// source, so it is tested with fixtures. Role grants are left out: their membership is not known
// offline, so they fail closed for certificate logins. Administrators are listed from the fresh
// verified directory with an expiry (adminsAllowed.sshAccounts). A person the account map names
// nowhere gets the same-name default (PROTOCOL.md 12.5).
func BuildIndex(p Policy, now time.Time) (Index, error) {
	return buildIndex(p, now, true)
}

// BuildMappedIndex is BuildIndex without the same-name default. Shared-server account creation reads
// it: the default lets a person into an existing account, never creates one.
func BuildMappedIndex(p Policy, now time.Time) (Index, error) {
	return buildIndex(p, now, false)
}

func buildIndex(p Policy, now time.Time, sameName bool) (Index, error) {
	doc, err := p.Policy()
	if err != nil {
		return Index{}, err
	}
	idx := Index{Version: IndexVersion, MachineID: doc.MachineID}
	if !doc.SSH.Enabled || !doc.SSH.PortalCert || p.PortalCertDisabled() {
		return idx, nil
	}
	idx.Enabled = true
	idx.RevokedDeviceKeys = p.RevokedDeviceKeys()
	revoked := func(keyID string) bool { return keyID != "" && slices.Contains(idx.RevokedDeviceKeys, keyID) }
	admins, adminsUntil := p.Admins()
	// The owner's chains: any device of the chain, for the accounts the account map gives them. On a lab
	// machine a signer counts only while they are a current administrator (VerifyRequester's rule). A revoked root
	// keeps the entry, because it still names the chain of the owner's live keys on the Mesh (rootRevoked).
	for _, s := range doc.Signers {
		if !p.OwnerActive(s.UserID) {
			continue
		}
		if p.IsLab() && !p.IsAdmin(s.UserID, s.RootKeyID) {
			continue
		}
		accounts := p.LoginAccounts(s.UserID, s.RootKeyID, sameName)
		req := policystore.Requester{UserID: s.UserID, RootKeyID: s.RootKeyID, Owner: true}
		allowed := allowedAccounts(p, now, req, policystore.GrantOwner, accounts)
		if len(allowed) > 0 {
			entry := IndexEntry{GrantID: policystore.GrantOwner, UserID: s.UserID, RootKeyID: s.RootKeyID, Accounts: allowed}
			entry.ValidBefore = now.Add(IndexOwnerTTL).UTC().Format(time.RFC3339)
			idx.Entries = append(idx.Entries, entry)
		}
	}
	// Administrators: the "admin" pseudo-grant for adminsAllowed.sshAccounts, any device of their chain. The
	// list comes from the verified directory and the entry expires with it, so a removed administrator loses
	// certificate logins at the next directory refresh, and at the latest when the snapshot goes stale.
	if len(doc.AdminsAllowed.SSHAccounts) > 0 && !adminsUntil.IsZero() {
		for _, a := range admins {
			if revoked(a.RootKeyID) {
				continue
			}
			req := policystore.Requester{UserID: a.UserID, RootKeyID: a.RootKeyID, Admin: true}
			allowed := allowedAccounts(p, now, req, policystore.GrantAdmin, doc.AdminsAllowed.SSHAccounts)
			if len(allowed) == 0 {
				continue
			}
			idx.Entries = append(idx.Entries, IndexEntry{
				GrantID: policystore.GrantAdmin, UserID: a.UserID, RootKeyID: a.RootKeyID, Accounts: allowed,
				ValidBefore: adminsUntil.UTC().Format(time.RFC3339),
			})
		}
	}
	// Grants to people: only user grantees, because they pin a chain root. Such an entry lasts no longer than the
	// directory snapshot that shows the person ACTIVE (PROTOCOL.md 12.1c, H4).
	dirUntil, dirFresh := p.DirectoryFreshUntil()
	for _, g := range doc.Grants {
		if g.Grantee.Type != "user" || !slices.Contains(g.Permissions, "SSH") || revoked(g.DeviceKey) {
			continue
		}
		accounts := p.LoginAccounts(g.Grantee.ID, g.Grantee.ChainRootKeyID, sameName)
		if len(g.SSHAccounts) > 0 {
			accounts = intersect(accounts, g.SSHAccounts)
		}
		req := policystore.Requester{UserID: g.Grantee.ID, DeviceKeyID: g.DeviceKey, RootKeyID: g.Grantee.ChainRootKeyID}
		allowed := allowedAccounts(p, now, req, g.ID, accounts)
		if len(allowed) == 0 {
			continue
		}
		entry := IndexEntry{GrantID: g.ID, UserID: g.Grantee.ID, DeviceKeyID: g.DeviceKey, RootKeyID: g.Grantee.ChainRootKeyID, Accounts: allowed}
		if g.Grantee.Type == "user" {
			if !dirFresh {
				continue
			}
			until := dirUntil
			if g.ExpiresAt != nil && g.ExpiresAt.Before(until) {
				until = g.ExpiresAt.Time
			}
			entry.ValidBefore = until.UTC().Format(time.RFC3339)
		} else if g.ExpiresAt != nil {
			entry.ValidBefore = g.ExpiresAt.Time.UTC().Format(time.RFC3339)
		}
		idx.Entries = append(idx.Entries, entry)
	}
	return idx, nil
}

// rootRevoked reports whether the chain root of e is revoked. Such an entry serves only the owner's logins from their
// own machine over the Mesh, where MeshLoginKeys has proven the live keys. Everything else ends with the root (H-8).
func (idx Index) rootRevoked(e IndexEntry) bool {
	return e.RootKeyID != "" && slices.Contains(idx.RevokedDeviceKeys, e.RootKeyID)
}

// allowedAccounts keeps the accounts that Authorize accepts for this requester and grant.
func allowedAccounts(p Policy, now time.Time, req policystore.Requester, grantID string, accounts []string) []string {
	var out []string
	for _, acc := range accounts {
		if d := p.Authorize(now, req, policystore.KindSSH, policystore.Target{GrantID: grantID, Account: acc}); d.Allowed {
			out = append(out, acc)
		}
	}
	return out
}

func intersect(a, b []string) []string {
	var out []string
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

// Carrier is the hsulabd tunnel that carried a login, as sshd reported its endpoint. Entry is the
// live tunnel; when hsulabd has none, Reason says why (no_tunnel, tunnel_stale, ...).
type Carrier struct {
	Entry  TunnelEntry
	Reason string
}

// Decide answers one principals query: keyID is the certificate key ID "userId:grantId:deviceKeyId"
// and user is the login name. A login is allowed only when the index allows the certificate AND the
// tunnel that carried it was opened by the same verified requester: the same user, grant, chain root
// and device key. The grant is this machine's: the index holds only this machine's policy. It returns the accounts the certificate
// may use (the login name when allowed, nothing otherwise) and a stable reason code. Fail closed:
// without a tunnel the answer is a refusal.
func Decide(idx Index, keyID, user string, now time.Time, carrier Carrier) ([]string, string) {
	if !idx.Enabled {
		return nil, ReasonDisabled
	}
	// The device key ID itself contains a colon ("sha256:…"), so split only twice.
	parts := strings.SplitN(keyID, ":", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, ReasonBadKeyID
	}
	userID, grantID, deviceKeyID := parts[0], parts[1], parts[2]
	if slices.Contains(idx.RevokedDeviceKeys, deviceKeyID) {
		return nil, ReasonDeviceRevoked
	}
	code := ReasonUnknownGrant
	for _, e := range idx.Entries {
		if e.GrantID != grantID || e.UserID != userID {
			continue
		}
		if e.DeviceKeyID != "" && e.DeviceKeyID != deviceKeyID {
			code = ReasonDeviceMismatch
			continue
		}
		if carrier.Entry.Mesh == nil && idx.rootRevoked(e) {
			code = ReasonDeviceRevoked
			continue
		}
		if e.ValidBefore != "" {
			until, err := time.Parse(time.RFC3339, e.ValidBefore)
			if err != nil || !now.Before(until) {
				code = ReasonExpired
				continue
			}
		}
		if slices.Contains(e.Accounts, user) {
			if refusal := tunnelRefusal(e, deviceKeyID, user, carrier); refusal != "" {
				code = refusal
				continue
			}
			return []string{user}, ReasonActive
		}
		code = ReasonWrongAccount
	}
	return nil, code
}

// tunnelRefusal checks the tunnel that carried the login against the index entry it would use and the certificate's
// device key. It returns "" when the tunnel was opened by that entry's requester, from the device the certificate
// names: a certificate works only through its own device's tunnel.
func tunnelRefusal(e IndexEntry, deviceKeyID, user string, c Carrier) string {
	if c.Reason != "" {
		return c.Reason
	}
	if c.Entry.UserID != e.UserID {
		return ReasonTunnelUserMismatch
	}
	if c.Entry.GrantID != e.GrantID {
		return ReasonTunnelGrantMismatch
	}
	// Every entry pins its chain root, an administrator's included.
	if c.Entry.RootKeyID != e.RootKeyID {
		return ReasonTunnelRootMismatch
	}
	// The certificate's key ID names the device it was issued to; the tunnel must be that device's. An entry bound to
	// one device key (a device grant) is checked against the same key by Decide.
	if m := c.Entry.Mesh; m != nil {
		if e.GrantID != policystore.GrantOwner || deviceKeyID == "" || !slices.Contains(m.Keys, deviceKeyID) {
			return ReasonTunnelDeviceMismatch
		}
		if user == "" || !slices.Contains(m.Accounts, user) {
			return ReasonTunnelAccountMismatch
		}
		return ""
	}
	if c.Entry.DeviceKeyID != deviceKeyID {
		return ReasonTunnelDeviceMismatch
	}
	// Every tunnel is bound to one account and carries logins as that account only, so a recheck that keeps it open
	// for that account never keeps another login alive. An entry without one (none is recorded) matches no login.
	if c.Entry.Account == "" || c.Entry.Account != user {
		return ReasonTunnelAccountMismatch
	}
	return ""
}

// WriteIndex stores the index atomically, readable by root and the helper's group only (writeHelperFile).
func WriteIndex(path string, idx Index) (bool, error) {
	if info, err := os.Stat(path); err == nil && (runtime.GOOS == "windows" || info.Mode().Perm() == helperFileMode) {
		if old, err := ReadIndex(path); err == nil && stillCovers(old, idx, time.Now()) {
			return false, nil
		}
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return false, err
	}
	data = append(data, '\n')
	return writeHelperFile(path, data)
}

// indexRewriteMargin is how much of an entry's time must be left to keep the file: two of the daemon's two-minute
// refreshes, so one that fails does not end a login.
const indexRewriteMargin = 4 * time.Minute

// stillCovers reports whether the file on disk says the same as next apart from later expiry times, and will last
// past the next refresh. It then stays: an idle machine need not rewrite it every two minutes. An entry whose time
// became shorter, or any other difference, is written at once.
func stillCovers(old, next Index, now time.Time) bool {
	if len(old.Entries) != len(next.Entries) {
		return false
	}
	a, b := old, next
	a.Entries, b.Entries = slices.Clone(old.Entries), slices.Clone(next.Entries)
	for i := range a.Entries {
		was, will := a.Entries[i].ValidBefore, b.Entries[i].ValidBefore
		a.Entries[i].ValidBefore, b.Entries[i].ValidBefore = "", ""
		if was == will {
			continue
		}
		from, err := time.Parse(time.RFC3339, was)
		if err != nil {
			return false
		}
		to, err := time.Parse(time.RFC3339, will)
		if err != nil || to.Before(from) || from.Sub(now) < indexRewriteMargin {
			return false
		}
	}
	// As the file has them: an empty list and none read the same.
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

// HelperUser is the account sshd runs the principals helper as (AuthorizedPrincipalsCommandUser).
const HelperUser = "nobody"

// helperFileMode keeps the index and the tunnel table from other local accounts: they name who may log in and which
// tunnels are open. Root writes them; the helper reads them through its primary group.
const helperFileMode os.FileMode = 0o640

// writeHelperFile writes a file the principals helper reads: mode 0640, group HelperUser's primary group. The group is
// set before the file is renamed into place, so the helper never sees it unreadable. An unprivileged writer (tests)
// keeps its own group.
func writeHelperFile(path string, data []byte) (bool, error) {
	gid := -1
	if os.Geteuid() == 0 {
		u, err := user.Lookup(HelperUser)
		if err != nil {
			return false, fmt.Errorf("principals helper user %s: %w", HelperUser, err)
		}
		if gid, err = strconv.Atoi(u.Gid); err != nil {
			return false, fmt.Errorf("principals helper group %q: %w", u.Gid, err)
		}
	}
	changed, err := writeOwned(path, data, helperFileMode, gid)
	if err != nil || changed {
		return changed, err
	}
	// Unchanged content: a file an older hsulabd wrote 0644 still gets the restricted mode and group.
	if err := os.Chmod(path, helperFileMode); err != nil {
		return false, err
	}
	if gid >= 0 {
		return false, os.Chown(path, 0, gid)
	}
	return false, nil
}

// ReadIndex loads an index file.
func ReadIndex(path string) (Index, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Index{}, err
	}
	var idx Index
	if err := json.Unmarshal(data, &idx); err != nil {
		return Index{}, fmt.Errorf("principals index: %w", err)
	}
	if idx.Version != IndexVersion {
		return Index{}, errors.New("principals index: unsupported version")
	}
	return idx, nil
}

// writeIfChanged writes data to path through a temporary file and a rename, and reports whether the
// content changed. Parent directories are created with mode 0755.
func writeIfChanged(path string, data []byte, mode os.FileMode) (bool, error) {
	return writeOwned(path, data, mode, -1)
}

// writeOwned is writeIfChanged that also gives the file root as owner and group gid when gid is not negative.
func writeOwned(path string, data []byte, mode os.FileMode, gid int) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // the helper user (nobody) must traverse this directory
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".hsulab-*")
	if err != nil {
		return false, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return false, err
	}
	if gid >= 0 {
		if err := os.Chown(tmp.Name(), 0, gid); err != nil {
			return false, err
		}
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return false, err
	}
	return true, nil
}
