package daemoncmd

import (
	"context"
	"path/filepath"
	"sync"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
)

// accountOps connects the control stream to the shared-server code. Removals and creations run one
// at a time, so a creation and a removal of the same account cannot interleave.
type accountOps struct {
	mu        sync.Mutex
	accounts  sshd.Accounts
	remover   *sshd.Remover
	confirmer *sshd.Confirmer
}

// newAccountOps wires the account operations for one machine. The used-ID files live in the state
// directory, so a restart keeps the single-use sets.
func newAccountOps(stateDir, goos string, ledger *service.Ledger, st *policystore.Store, v policy.Verifier) *accountOps {
	acc := sshd.Accounts{Runner: sshd.ExecRunner{}, Ledger: ledger, GOOS: goos}
	return &accountOps{
		accounts:  acc,
		remover:   &sshd.Remover{Accounts: acc, State: st, Verifier: v, Path: filepath.Join(stateDir, "removal-ids.json")},
		confirmer: &sshd.Confirmer{Accounts: acc, State: st, Path: filepath.Join(stateDir, "confirmation-ids.json")},
	}
}

// Remove implements core.AccountOps.
func (a *accountOps) Remove(ctx context.Context, document []byte) (core.RemovalOutcome, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out, err := a.remover.Apply(ctx, document)
	return core.RemovalOutcome{RemovalID: out.RemovalID, OK: out.OK, Code: out.Code, Ran: out.Ran}, err
}

// Confirm implements core.AccountOps.
func (a *accountOps) Confirm(ctx context.Context, req core.AccountConfirm) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.confirmer.Confirm(ctx, sshd.ConfirmRequest{
		ConfirmationID: req.ConfirmationID, UserID: req.UserID, GrantID: req.GrantID,
		Account: req.Account, ExpiresAt: req.ExpiresAt,
	})
}

// Records implements core.AccountOps.
func (a *accountOps) Records(ctx context.Context) ([]core.AccountRecord, error) {
	recs, err := a.accounts.Records(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]core.AccountRecord, 0, len(recs))
	for _, r := range recs {
		out = append(out, core.AccountRecord{
			Username: r.Username, ForUserID: r.ForUserID, CreatedAt: r.CreatedAt, Groups: r.Groups, HomeBytes: r.HomeBytes,
		})
	}
	return out, nil
}
