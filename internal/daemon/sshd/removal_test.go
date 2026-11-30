package sshd

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

// signedRemoval signs a removal document with the owner's chain key, as a CLI device would.
func signedRemoval(t *testing.T, o owner, doc policy.AccountRemoval) []byte {
	t.Helper()
	payload, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(o.pin, o.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	env := policy.NewEnvelope(payload, sig)
	env.Chains = []policy.ChainProof{{Links: []policy.Envelope{o.root}}}
	data, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Only a signed, fresh, single-use removal deletes accounts, and only ledger-recorded ones; the home
// directory goes only when the document says so.
func TestRemoverAppliesSignedRemovalOfRecordedAccounts(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	r := newFakeRunner()
	accounts, ledger := newAccounts(t, r, "linux")
	if err := ledger.Add(service.LedgerEntry{Kind: service.KindAccount, Name: "alice"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	remover := &Remover{Accounts: accounts, State: w.store, Verifier: fxVerifier, Now: func() time.Time { return now }}

	doc := policy.AccountRemoval{
		Type: policy.TypeAccountRemoval, RemovalID: uuid.NewString(), MachineID: fxMachineID,
		Accounts: []policy.AccountRemoved{{Username: "alice", RemoveHome: false}},
		IssuedAt: policy.NewTimestamp(now),
	}
	env := signedRemoval(t, w.owner, doc)
	out, err := remover.Apply(context.Background(), env)
	if err != nil || !out.Ran || !out.OK || len(out.Removed) != 1 {
		t.Fatalf("apply: %+v %v", out, err)
	}
	if !r.called("userdel alice") || r.called("userdel -r alice") {
		t.Fatal("home directory handling does not match the document")
	}
	// A replay resends the stored result and runs nothing.
	again, err := remover.Apply(context.Background(), env)
	if err != nil || again.Ran || !again.OK || again.RemovalID != out.RemovalID {
		t.Fatalf("replay = %+v, %v; want the stored success", again, err)
	}

	// A document naming an account the ledger does not record changes nothing.
	other := policy.AccountRemoval{
		Type: policy.TypeAccountRemoval, RemovalID: uuid.NewString(), MachineID: fxMachineID,
		Accounts: []policy.AccountRemoved{{Username: "bob", RemoveHome: true}},
		IssuedAt: policy.NewTimestamp(now),
	}
	if out, err := remover.Apply(context.Background(), signedRemoval(t, w.owner, other)); !errors.Is(err, ErrNotRecorded) || out.Code != "account_not_recorded" {
		t.Fatalf("unrecorded account = %+v, %v", out, err)
	}
	if r.called("userdel -r bob") || r.called("userdel bob") {
		t.Fatal("an unrecorded account was touched")
	}

	// Older than the window: refused.
	stale := policy.AccountRemoval{
		Type: policy.TypeAccountRemoval, RemovalID: uuid.NewString(), MachineID: fxMachineID,
		Accounts: []policy.AccountRemoved{{Username: "alice", RemoveHome: true}},
		IssuedAt: policy.NewTimestamp(now.Add(-policy.MaxAccountRemovalAge - time.Minute)),
	}
	if _, err := remover.Apply(context.Background(), signedRemoval(t, w.owner, stale)); err == nil {
		t.Fatal("stale removal accepted")
	}
}

// A removal that ran is answered with its stored result after a restart too, and nothing runs again.
func TestRemoverReplayAfterRestartResendsResult(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	r := newFakeRunner()
	accounts, ledger := newAccounts(t, r, "linux")
	if err := ledger.Add(service.LedgerEntry{Kind: service.KindAccount, Name: "alice"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "removal-ids.json")
	first := &Remover{Accounts: accounts, State: w.store, Verifier: fxVerifier, Now: func() time.Time { return now }, Path: path}
	doc := policy.AccountRemoval{
		Type: policy.TypeAccountRemoval, RemovalID: uuid.NewString(), MachineID: fxMachineID,
		Accounts: []policy.AccountRemoved{{Username: "alice", RemoveHome: false}},
		IssuedAt: policy.NewTimestamp(now),
	}
	env := signedRemoval(t, w.owner, doc)
	if out, err := first.Apply(context.Background(), env); err != nil || !out.Ran {
		t.Fatalf("first run: %+v, %v", out, err)
	}
	ran := len(r.calls)

	restarted := &Remover{Accounts: accounts, State: w.store, Verifier: fxVerifier, Now: func() time.Time { return now }, Path: path}
	out, err := restarted.Apply(context.Background(), env)
	if err != nil || out.Ran || !out.OK || out.RemovalID != doc.RemovalID {
		t.Fatalf("replay after restart: %+v, %v; want the stored success", out, err)
	}
	if len(r.calls) != ran {
		t.Fatalf("replay ran %d more commands", len(r.calls)-ran)
	}
}
