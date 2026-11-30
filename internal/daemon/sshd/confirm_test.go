package sshd

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// sharedOn is the test SSH policy with shared-server mode on, creating accounts with one group.
func sharedOn(o owner) policy.SSHPolicy {
	s := sshOn(o)
	s.SharedServer = policy.SharedServer{Enabled: true, Groups: []string{"docker"}}
	return s
}

func confirmReq(o owner, id, account string, expires time.Time) ConfirmRequest {
	return ConfirmRequest{ConfirmationID: id, UserID: o.userID, GrantID: policystore.GrantOwner, Account: account, ExpiresAt: expires}
}

// A relayed confirmation creates the mapped account once, with the policy's groups, and records it.
// Expired, replayed, unmapped and overlay-refused confirmations change nothing.
func TestConfirmerCreatesOnlyMappedAccountsOnce(t *testing.T) {
	w := newWorld(t, sharedOn, grantAlice)
	r := newFakeRunner()
	r.fail["getent passwd alice"] = errors.New("exit 2") // no such account yet
	accounts, ledger := newAccounts(t, r, "linux")
	now := time.Now().UTC()
	c := &Confirmer{Accounts: accounts, State: w.store, Now: func() time.Time { return now }}

	if _, err := c.Confirm(context.Background(), confirmReq(w.owner, "c1", "alice", now.Add(time.Minute))); err != nil {
		t.Fatalf("mapped confirmation refused: %v", err)
	}
	if !r.called("useradd -m -s /bin/bash -c HsuLab " + w.owner.userID + " alice") {
		t.Fatal("useradd was not run")
	}
	if !r.called("usermod -aG docker alice") {
		t.Fatal("group docker was not applied")
	}
	entries, _ := ledger.Entries()
	if len(entries) != 1 || entries[0].Name != "alice" || entries[0].ForUserID != w.owner.userID || len(entries[0].Groups) != 1 {
		t.Fatalf("ledger = %+v", entries)
	}
	if _, err := c.Confirm(context.Background(), confirmReq(w.owner, "c1", "alice", now.Add(time.Minute))); !errors.Is(err, ErrConfirmReplayed) {
		t.Fatalf("replay = %v", err)
	}
	if _, err := c.Confirm(context.Background(), confirmReq(w.owner, "c2", "alice", now)); !errors.Is(err, ErrConfirmExpired) {
		t.Fatalf("expired = %v", err)
	}
	if _, err := c.Confirm(context.Background(), confirmReq(w.owner, "c3", "carol", now.Add(time.Minute))); !errors.Is(err, ErrConfirmNotMapped) {
		t.Fatalf("unmapped = %v", err)
	}
	if _, err := c.Confirm(context.Background(), confirmReq(w.owner, "c4", "alice", now.Add(time.Hour))); !errors.Is(err, ErrConfirmWindowInvalid) {
		t.Fatalf("over-long window = %v", err)
	}
}

// disable_shared_server in the overlay refuses creation even when the signed policy allows it.
func TestConfirmerRefusesWhenSharedServerReduced(t *testing.T) {
	w := newWorld(t, sharedOn, grantAlice)
	r := newFakeRunner()
	accounts, _ := newAccounts(t, r, "linux")
	now := time.Now().UTC()
	if _, err := w.store.ApplyReductions([]policystore.Reduction{{Seq: 1, Kind: "disable_shared_server", ServerTime: now}}); err != nil {
		t.Fatal(err)
	}
	c := &Confirmer{Accounts: accounts, State: w.store, Now: func() time.Time { return now }}
	if _, err := c.Confirm(context.Background(), confirmReq(w.owner, "c1", "alice", now.Add(time.Minute))); !errors.Is(err, ErrSharedServerOff) {
		t.Fatalf("reduced = %v", err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("commands ran: %v", r.calls)
	}
}

// A confirmation for an account that already exists succeeds with already_exists: nothing runs and the
// ledger gets no entry (PROTOCOL 12.1a, I4 follow-ups).
func TestConfirmerExistingAccountIsAlreadyExists(t *testing.T) {
	w := newWorld(t, sharedOn, grantAlice)
	r := newFakeRunner()
	r.output["getent passwd alice"] = "alice:x:1001:1001::/home/alice:/bin/bash\n"
	accounts, ledger := newAccounts(t, r, "linux")
	now := time.Now().UTC()
	c := &Confirmer{Accounts: accounts, State: w.store, Now: func() time.Time { return now }}

	code, err := c.Confirm(context.Background(), confirmReq(w.owner, "c1", "alice", now.Add(time.Minute)))
	if err != nil || code != CodeAlreadyExists {
		t.Fatalf("existing account: code %q, err %v; want %s and no error", code, err, CodeAlreadyExists)
	}
	if r.called("useradd -m -s /bin/bash -c HsuLab " + w.owner.userID + " alice") {
		t.Fatal("useradd ran for an existing account")
	}
	if entries, _ := ledger.Entries(); len(entries) != 0 {
		t.Fatalf("ledger entries for an existing account: %+v", entries)
	}
}
