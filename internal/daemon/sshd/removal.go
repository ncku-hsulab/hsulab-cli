package sshd

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ErrRemovalReplayed means a removalId was claimed but has no stored result: the earlier run did not
// finish (for example the daemon stopped in the middle), so it is not run again.
var ErrRemovalReplayed = errors.New("account_removal_replayed")

// ErrRemovalInterrupted is the code reported for a claimed removal that never stored a result.
var ErrRemovalInterrupted = errors.New("removal_interrupted")

// StateSource is the verified machine state a removal is checked against (policystore.Store).
type StateSource interface {
	MachineState() policy.MachineState
}

// Outcome is the result of one removal, the value Connect receives as AccountRemovalResult. RemovalID is
// empty when the document did not carry a readable removalId; nothing can be reported then.
type Outcome struct {
	RemovalID string
	OK        bool
	Code      string
	// Ran is true when this call executed the removal. A replay reports the stored result and runs nothing.
	Ran bool
	// Removed lists the accounts removed when Ran is true.
	Removed []policy.AccountRemoved
}

// Remover applies signed account removals (hsulab.account-removal/1, PROTOCOL 12.1a). The document
// must be at most policy.MaxAccountRemovalAge (24 h) old, signed by a signer pinned in the current
// policy, and name only accounts the ledger records. Each removalId runs once. Its result is stored
// with the used IDs at Path, so a replay (for example after a relay restart) gets the same result
// back and nothing is removed twice.
type Remover struct {
	Accounts Accounts
	State    StateSource
	Verifier policy.Verifier
	Now      func() time.Time
	// Path is the file that keeps the used removalIds and their results. Empty keeps them in memory only (tests).
	Path string

	once sync.Once
	ids  idStore
}

// Apply verifies and applies one removal document. A refusal returns an Outcome with OK false and the
// error; a removalId that already ran returns its stored result. The ID is claimed before anything is
// removed, so a failure on one account cannot be retried by replaying the same document.
func (r *Remover) Apply(ctx context.Context, document []byte) (Outcome, error) {
	r.once.Do(func() { r.ids.Path = r.Path })
	env, err := policy.DecodeEnvelope(document)
	if err != nil {
		return Outcome{}, err
	}
	now := r.now()
	doc, err := policy.AcceptAccountRemoval(env, r.State.MachineState(), r.Verifier, now)
	if err != nil {
		return Outcome{RemovalID: payloadRemovalID(env), Code: CodeOf(err)}, err
	}
	fail := func(err error) (Outcome, error) {
		return Outcome{RemovalID: doc.RemovalID, Code: CodeOf(err)}, err
	}
	fresh, err := r.ids.claim(doc.RemovalID, doc.IssuedAt.Add(policy.MaxAccountRemovalAge), now)
	if err != nil {
		return fail(err)
	}
	if !fresh {
		res, found, err := r.ids.result(doc.RemovalID)
		if err != nil {
			return fail(err)
		}
		if found {
			return Outcome{RemovalID: doc.RemovalID, OK: res.OK, Code: res.Code}, nil
		}
		return Outcome{RemovalID: doc.RemovalID, Code: CodeOf(ErrRemovalInterrupted)}, ErrRemovalReplayed
	}
	runErr := r.Accounts.RemoveSigned(ctx, doc.Accounts)
	res := IDResult{OK: runErr == nil, Code: CodeOf(runErr)}
	if err := r.ids.finish(doc.RemovalID, res); err != nil {
		// The removal ran; the result is still reported now, and a replay after a restart would find no result.
		return Outcome{RemovalID: doc.RemovalID, OK: res.OK, Code: res.Code, Ran: true, Removed: doc.Accounts}, err
	}
	return Outcome{RemovalID: doc.RemovalID, OK: res.OK, Code: res.Code, Ran: true, Removed: doc.Accounts}, runErr
}

func (r *Remover) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// payloadRemovalID reads removalId from the envelope payload without verifying it. It is used only to
// address a refusal to Connect, which needs the ID to end the queue for that removal.
func payloadRemovalID(env policy.Envelope) string {
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		return ""
	}
	var p struct {
		RemovalID string `json:"removalId"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return ""
	}
	if !uuidText.MatchString(p.RemovalID) {
		return ""
	}
	return p.RemovalID
}

// uuidText matches a canonical UUID.
var uuidText = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// snakeCode matches a stable code such as account_exists. Other error text never leaves the daemon.
var snakeCode = regexp.MustCompile(`^[a-z][a-z_]{2,63}$`)

// CodeOf maps an error to the stable code reported to Connect: a policy code, a snake_case error name,
// or account_operation_failed.
func CodeOf(err error) string {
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
