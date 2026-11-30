package core

import (
	"context"
	"regexp"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// AccountOps is the shared-server side of the control stream (PROTOCOL 12.1a). The implementation
// verifies everything it acts on; the daemon only carries the messages and replies with the outcome.
type AccountOps interface {
	// Remove applies a signed account-removal document (or resends the stored result of one that ran).
	Remove(ctx context.Context, document []byte) (RemovalOutcome, error)
	// Confirm creates one account for a confirmed person, after re-checking the signed policy. It returns
	// an empty code when the account was created, or a success-like code such as already_exists.
	Confirm(ctx context.Context, req AccountConfirm) (string, error)
	// Records lists the account ledger for the local_accounts report.
	Records(ctx context.Context) ([]AccountRecord, error)
}

// AccountConfirm is one AccountCreateConfirm from Connect.
type AccountConfirm struct {
	ConfirmationID string
	UserID         string
	GrantID        string
	Account        string
	ExpiresAt      time.Time
}

// RemovalOutcome is what one AccountRemovalResult reports. RemovalID is empty when the document named none.
type RemovalOutcome struct {
	RemovalID string
	OK        bool
	Code      string
	// Ran is true when this removal ran now; a replay reports the stored result and Ran stays false.
	Ran bool
}

// AccountRecord is one ledger account. HomeBytes is nil when it could not be measured.
type AccountRecord struct {
	Username  string
	ForUserID string
	CreatedAt time.Time
	Groups    []string
	HomeBytes *uint64
}

// snakeCode matches a stable code such as account_exists. Other error text is not sent to Connect.
var snakeCode = regexp.MustCompile(`^[a-z][a-z_]{2,63}$`)

// errorCode maps an error to the code reported to Connect: a policy code, a stable snake_case
// error name, or a generic code.
func errorCode(err error) string {
	if err == nil {
		return ""
	}
	if c := policy.CodeOf(err); c != "" {
		return c
	}
	if snakeCode.MatchString(err.Error()) {
		return err.Error()
	}
	return "account_operation_failed"
}

// removeAccounts runs one AccountRemovalOut and replies with AccountRemovalResult. Every removal that
// names a removalId gets a result, refusals included, because a result ends the relay's queue for it.
// A removalId that already ran gets its stored result back and nothing runs again.
func (d *Daemon) removeAccounts(ctx context.Context, send func(*controlv1.Envelope), document []byte) {
	if d.deps.Accounts == nil {
		send(&controlv1.Envelope{Body: &controlv1.Envelope_AccountRemovalResult{AccountRemovalResult: &controlv1.AccountRemovalResult{
			Ok: false, Code: "shared_server_unsupported",
		}}})
		return
	}
	out, err := d.deps.Accounts.Remove(ctx, document)
	if err != nil {
		d.deps.Log.Warn("account removal refused", "code", out.Code)
	}
	if out.RemovalID != "" {
		send(&controlv1.Envelope{Body: &controlv1.Envelope_AccountRemovalResult{AccountRemovalResult: &controlv1.AccountRemovalResult{
			RemovalId: out.RemovalID, Ok: out.OK, Code: out.Code,
		}}})
	}
	if out.Ran {
		d.reportLocalAccounts(ctx, send)
	}
}

// confirmAccount runs one AccountCreateConfirm and replies with AccountCreateResult.
func (d *Daemon) confirmAccount(ctx context.Context, send func(*controlv1.Envelope), req AccountConfirm) {
	if d.deps.Accounts == nil {
		send(&controlv1.Envelope{Body: &controlv1.Envelope_AccountCreateResult{AccountCreateResult: &controlv1.AccountCreateResult{
			ConfirmationId: req.ConfirmationID, Ok: false, Code: "shared_server_unsupported",
		}}})
		return
	}
	code, err := d.deps.Accounts.Confirm(ctx, req)
	res := &controlv1.AccountCreateResult{ConfirmationId: req.ConfirmationID, Ok: err == nil, Code: code}
	if err != nil {
		res.Code = errorCode(err)
	}
	send(&controlv1.Envelope{Body: &controlv1.Envelope_AccountCreateResult{AccountCreateResult: res}})
	// A created account changes the ledger; an existing one (already_exists) does not.
	if err == nil && code == "" {
		d.reportLocalAccounts(ctx, send)
	}
}

// reportLocalAccounts sends the full ledger. Each report replaces the server's list, so an empty
// list is sent too.
func (d *Daemon) reportLocalAccounts(ctx context.Context, send func(*controlv1.Envelope)) {
	if d.deps.Accounts == nil {
		return
	}
	recs, err := d.deps.Accounts.Records(ctx)
	if err != nil {
		d.deps.Log.Warn("local accounts not reported", "error", errorCode(err))
		return
	}
	msg := &controlv1.LocalAccounts{Accounts: make([]*controlv1.LocalAccount, 0, len(recs))}
	for _, r := range recs {
		la := &controlv1.LocalAccount{
			Username:  r.Username,
			ForUserId: r.ForUserID,
			CreatedAt: timestamppb.New(r.CreatedAt),
			Groups:    append([]string{}, r.Groups...),
		}
		if r.HomeBytes != nil {
			v := *r.HomeBytes
			la.HomeBytes = &v
		}
		msg.Accounts = append(msg.Accounts, la)
	}
	send(&controlv1.Envelope{Body: &controlv1.Envelope_LocalAccounts{LocalAccounts: msg}})
}

// applyPortalKeyPin verifies a PortalKeyPin against the pinned signers and re-pins the Portal keys.
func (d *Daemon) applyPortalKeyPin(document []byte) {
	if d.deps.Policy == nil {
		return
	}
	pin, err := d.deps.Policy.VerifyPortalKeyPin(document, d.deps.Now())
	if err != nil {
		d.deps.Log.Warn("portal key pin refused", "code", errorCode(err))
		return
	}
	if err := d.acceptPortalPin(pin.Kids, pin.IssuedAt.Time); err != nil {
		d.deps.Log.Warn("portal key pin not applied", "code", errorCode(err))
		return
	}
	d.deps.Log.Info("portal keys re-pinned", "count", len(pin.Kids))
}
