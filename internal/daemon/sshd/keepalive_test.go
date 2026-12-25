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

// A revoked chain root only names the chain (PROTOCOL.md 12.35): a live key still logs in and gets its account, through
// a relay tunnel and over the Mesh alike. The revoked key itself does not.
func TestRevokedRootKeepsOwnerLogin(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	now := time.Now()
	doc, err := w.store.Policy()
	if err != nil {
		t.Fatal(err)
	}
	root, owner := doc.Signers[0].RootKeyID, doc.Signers[0].UserID
	if err := w.store.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: owner, KeyID: root}}); err != nil {
		t.Fatal(err)
	}
	idx, err := BuildIndex(w.store, now)
	if err != nil {
		t.Fatal(err)
	}
	if !ownerLogin(t, idx, w, now) {
		t.Fatal("a live key was refused because its chain root is revoked")
	}
	if !indexAllows(idx, ConfirmRequest{GrantID: "owner", UserID: owner, Account: "alice"}) {
		t.Fatal("no account can be created because the chain root is revoked")
	}
	tunnel := Carrier{Entry: TunnelEntry{UserID: owner, GrantID: "owner", RootKeyID: root, DeviceKeyID: root, Account: "alice"}}
	mesh := Carrier{Entry: TunnelEntry{UserID: owner, GrantID: "owner", RootKeyID: root, Mesh: &MeshLogin{Keys: []string{"sha256:dev", root}, Accounts: []string{"alice"}}}}
	for _, carrier := range []Carrier{tunnel, mesh} {
		if _, code := Decide(idx, owner+":owner:"+root, "alice", now, carrier); code != ReasonDeviceRevoked {
			t.Fatal("the revoked key still logs in", code)
		}
	}
	if _, code := Decide(idx, owner+":owner:sha256:dev", "alice", now, mesh); code != ReasonActive {
		t.Fatal("a live key was refused over the Mesh", code)
	}
}
