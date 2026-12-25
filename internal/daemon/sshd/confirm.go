package sshd

import (
	"context"
	"errors"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ConfirmWindow is how long Connect keeps a shared-server confirmation open (PROTOCOL 12.1a, 2 min).
const ConfirmWindow = 2 * time.Minute

// CodeAlreadyExists is the success-like code of a confirmation whose account already exists locally.
// Nothing is created and no ledger entry is written (PROTOCOL 12.1a, I4 follow-ups).
const CodeAlreadyExists = "already_exists"

// Codes of a refused confirmation. They reach Connect and the CLI.
var (
	ErrConfirmExpired       = errors.New("confirmation_expired")
	ErrConfirmReplayed      = errors.New("confirmation_replayed")
	ErrConfirmNotMapped     = errors.New("account_not_mapped")
	ErrSharedServerOff      = errors.New("shared_server_disabled")
	ErrConfirmWindowInvalid = errors.New("confirmation_window_invalid")
)

// ConfirmPolicy is what a confirmation is checked against: the principals index inputs and the
// shared-server overlay. policystore.Store satisfies it.
type ConfirmPolicy interface {
	Policy
	SharedServerReduced() bool
}

// ConfirmRequest is one AccountCreateConfirm from Connect.
type ConfirmRequest struct {
	ConfirmationID string
	UserID         string
	GrantID        string
	Account        string
	ExpiresAt      time.Time
}

// Confirmer creates a missing account for a person only when Connect relays a confirmation. The
// daemon re-derives the allowed accounts from its own verified policy and overlay, so a relayed
// message that names an account the person is not mapped to changes nothing.
type Confirmer struct {
	Accounts Accounts
	State    ConfirmPolicy
	Now      func() time.Time
	// Path persists the used confirmation IDs. Empty keeps them in memory (tests).
	Path string

	ids idStore
}

// Confirm checks the request and, when it passes, creates the account with the fixed plan. It returns
// an empty code when the account was created, and CodeAlreadyExists (with no error) when the account
// already exists: nothing changes then, and the ledger gets no entry.
func (c *Confirmer) Confirm(ctx context.Context, req ConfirmRequest) (string, error) {
	c.ids.Path = c.Path
	now := c.now()
	if !now.Before(req.ExpiresAt) {
		return "", ErrConfirmExpired
	}
	if req.ExpiresAt.Sub(now) > ConfirmWindow+policy.MaxClockSkew {
		return "", ErrConfirmWindowInvalid
	}
	doc, err := c.State.Policy()
	if err != nil {
		return "", err
	}
	if !doc.SSH.Enabled || !doc.SSH.SharedServer.Enabled || c.State.SharedServerReduced() {
		return "", ErrSharedServerOff
	}
	idx, err := BuildMappedIndex(c.State, now)
	if err != nil {
		return "", err
	}
	if !indexAllows(idx, req) {
		return "", ErrConfirmNotMapped
	}
	fresh, err := c.ids.claim(req.ConfirmationID, req.ExpiresAt, now)
	if err != nil {
		return "", err
	}
	if !fresh {
		return "", ErrConfirmReplayed
	}
	plan, err := PlanCreate(req.Account, req.UserID, doc.SSH.SharedServer.Groups)
	if err != nil {
		return "", err
	}
	plan.ForUserID = req.UserID
	if err := c.Accounts.Create(ctx, plan); err != nil {
		if errors.Is(err, ErrAccountExists) {
			return CodeAlreadyExists, nil
		}
		return "", err
	}
	return "", nil
}

// indexAllows reports whether the verified index lets the grant (or the owner's chain) log in as
// the account. The index already has the account map, grant rules, overlay and revocations applied.
func indexAllows(idx Index, req ConfirmRequest) bool {
	if !idx.Enabled {
		return false
	}
	for _, e := range idx.Entries {
		if e.GrantID != req.GrantID || e.UserID != req.UserID || idx.rootRevoked(e) {
			continue
		}
		for _, a := range e.Accounts {
			if a == req.Account {
				return true
			}
		}
	}
	return false
}

func (c *Confirmer) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}
