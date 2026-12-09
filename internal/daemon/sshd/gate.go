package sshd

import (
	"errors"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/forward"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// Policy is the verified policy the gate reads. policystore.Store satisfies it.
type Policy interface {
	Policy() (policy.MachinePolicy, error)
	Authorize(now time.Time, req policystore.Requester, kind policystore.Kind, target policystore.Target) policystore.Decision
	// PortalCertDisabled reports the disable_portal_cert reduction (Portal-certificate logins only).
	PortalCertDisabled() bool
	// RevokedDeviceKeys lists the revoked device key IDs (revocation of a chain key).
	RevokedDeviceKeys() []string
	// LoginAccounts lists the accounts one user chain logs in as: the account map, else (sameName) the
	// same-name default (policystore.Store.LoginAccounts).
	LoginAccounts(userID, rootKeyID string, sameName bool) []string
	// Admins lists the current administrators, each with the chain it logs in through, from a fresh verified
	// directory, and when that list expires (policystore.Store.Admins). Empty without a fresh directory.
	Admins() ([]policy.SignerChain, time.Time)
	// IsAdmin is the one administrator rule for a chain (policystore.Store.IsAdmin).
	IsAdmin(userID, rootKeyID string) bool
	// IsLab reports a lab machine, whose signers hold owner rights only while they are administrators.
	IsLab() bool
	// OwnerActive reports whether a personal machine's owner signer keeps owner rights: the latest verified directory
	// snapshot does not list the user as disabled (policystore.Store.OwnerActive, M1).
	OwnerActive(userID string) bool
	// DirectoryFreshUntil says when the verified directory snapshot stops being fresh (policystore.Store). User-grant
	// entries of the principals index expire then (PROTOCOL.md 12.1c, H4).
	DirectoryFreshUntil() (time.Time, bool)
}

// Gate decides SSH tunnels toward the local sshd (forward.SSHGate). A tunnel is allowed when the
// requester holds an active grant with SSH permission and at least one account (the grant's, or the
// grantee's login accounts when it names none),
// or is the owner, or an administrator allowed by policy. The per-login account check happens in
// sshd through the principals helper; the tunnel itself is not account-specific.
type Gate struct {
	Policy Policy
	// SSHPort is the local sshd port. Zero means 22.
	SSHPort int
}

// Port implements forward.SSHGate.
func (g Gate) Port() int {
	if g.SSHPort == 0 {
		return forward.SSHPort
	}
	return g.SSHPort
}

// Allow implements forward.SSHGate. The returned error is a stable reason code, never peer text.
func (g Gate) Allow(now time.Time, req policystore.Requester, grantID string) error {
	doc, err := g.Policy.Policy()
	if err != nil {
		return errors.New("no_policy")
	}
	if !doc.SSH.Enabled {
		return errors.New("ssh_disabled")
	}
	switch grantID {
	case policystore.GrantOwner:
		return decide(g.Policy.Authorize(now, req, policystore.KindSSH, policystore.Target{GrantID: grantID}), "not_owner")
	case policystore.GrantAdmin:
		for _, acc := range doc.AdminsAllowed.SSHAccounts {
			if d := g.Policy.Authorize(now, req, policystore.KindSSH, policystore.Target{GrantID: grantID, Account: acc}); d.Allowed {
				return nil
			}
		}
		return errors.New("not_admin")
	case "":
		return errors.New("grant_required")
	}
	grant, ok := findGrant(doc, grantID)
	if !ok {
		return errors.New("no_grant")
	}
	// A grant that names no accounts uses the grantee's login accounts (account map, else same-name default).
	accounts := grant.SSHAccounts
	if len(accounts) == 0 && grant.Grantee.Type == "user" {
		accounts = g.Policy.LoginAccounts(grant.Grantee.ID, grant.Grantee.ChainRootKeyID, true)
	}
	if len(accounts) == 0 {
		return errors.New("no_account")
	}
	// The policy names the reason: an overlay reduction wins, otherwise the grant itself is not live
	// for this requester (revoked, expired, bound to another device, or another person's).
	reason := "no_grant"
	for _, acc := range accounts {
		d := g.Policy.Authorize(now, req, policystore.KindSSH, policystore.Target{GrantID: grantID, Account: acc})
		if d.Allowed {
			return nil
		}
		if strings.HasPrefix(d.Reason, "reduced:") {
			return errors.New(d.Reason)
		}
		reason = d.Reason
	}
	return errors.New(reason)
}

// decide turns an overlay or grant decision into a refusal. A refusal carries the policy's stable
// reason code (for example reduced:disable_ssh) when it has one, otherwise fallback.
func decide(d policystore.Decision, fallback string) error {
	if d.Allowed {
		return nil
	}
	if d.Reason != "" {
		return errors.New(d.Reason)
	}
	return errors.New(fallback)
}

func findGrant(doc policy.MachinePolicy, id string) (policy.Grant, bool) {
	for _, g := range doc.Grants {
		if g.ID == id {
			return g, true
		}
	}
	return policy.Grant{}, false
}

var _ forward.SSHGate = Gate{}
