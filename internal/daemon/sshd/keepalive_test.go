package sshd

import (
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ownerLogin reports whether the owner's certificate login is allowed by idx at now, through the tunnel the owner's
// requester opened (the same user, the same grant and root).
func ownerLogin(t *testing.T, idx Index, w world, now time.Time) bool {
	t.Helper()
	var e *IndexEntry
	for i := range idx.Entries {
		if idx.Entries[i].GrantID == "owner" {
			e = &idx.Entries[i]
		}
	}
	if e == nil || len(e.Accounts) == 0 {
		return false
	}
	key := e.UserID + ":owner:sha256:dev"
	carrier := Carrier{Entry: TunnelEntry{UserID: e.UserID, GrantID: e.GrantID, Account: "alice", RootKeyID: e.RootKeyID, DeviceKeyID: "sha256:dev"}}
	accounts, _ := Decide(idx, key, e.Accounts[0], now, carrier)
	return len(accounts) > 0
}

// A healthy daemon rewrites the index every two minutes, so owner logins keep working across thirty minutes. When it
// stops, the entries expire within IndexOwnerTTL (M-3, owner keep-alive).
func TestOwnerIndexStaysValidWhileDaemonHealthy(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	for step := 0; step <= 30; step += 2 {
		at := now.Add(time.Duration(step) * time.Minute)
		idx, err := BuildIndex(w.store, at)
		if err != nil {
			t.Fatal(err)
		}
		if !ownerLogin(t, idx, w, at) {
			t.Fatalf("owner login refused at minute %d while the daemon is healthy", step)
		}
	}
	// The daemon stops after minute 30: the last index is still valid until IndexOwnerTTL passes, then it expires.
	last, _ := BuildIndex(w.store, now.Add(30*time.Minute))
	if !ownerLogin(t, last, w, now.Add(30*time.Minute+IndexOwnerTTL-time.Second)) {
		t.Fatal("owner login refused before the index expired")
	}
	if ownerLogin(t, last, w, now.Add(30*time.Minute+IndexOwnerTTL)) {
		t.Fatal("owner login still allowed after a stopped daemon's index expired")
	}
}

// A revoked chain root ends the owner's certificate logins, except from the owner's own machine over the Mesh with a
// key that is still live (PROTOCOL.md 12.34).
func TestRevokedRootEndsOwnerLogin(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	now := time.Now()
	before, _ := BuildIndex(w.store, now)
	if !ownerLogin(t, before, w, now) {
		t.Fatal("owner login refused before revocation")
	}
	doc, err := w.store.Policy()
	if err != nil {
		t.Fatal(err)
	}
	rootKey := doc.Signers[0].RootKeyID
	if err := w.store.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{KeyID: rootKey}}); err != nil {
		t.Fatal(err)
	}
	after, _ := BuildIndex(w.store, now)
	if ownerLogin(t, after, w, now) {
		t.Fatal("owner login still allowed after its chain root was revoked")
	}
	owner := doc.Signers[0].UserID
	carrier := Carrier{Entry: TunnelEntry{UserID: owner, GrantID: "owner", RootKeyID: rootKey, Mesh: &MeshLogin{Keys: []string{"sha256:dev", rootKey}, Accounts: []string{"alice"}}}}
	if _, code := Decide(after, owner+":owner:sha256:dev", "alice", now, carrier); code != ReasonActive {
		t.Fatal("a live key of the owner's own machine was refused", code)
	}
	if _, code := Decide(after, owner+":owner:"+rootKey, "alice", now, carrier); code != ReasonDeviceRevoked {
		t.Fatal("the revoked root still logs in", code)
	}
	if indexAllows(after, ConfirmRequest{GrantID: "owner", UserID: owner, Account: "alice"}) {
		t.Fatal("an account can still be created through a revoked root")
	}
}
