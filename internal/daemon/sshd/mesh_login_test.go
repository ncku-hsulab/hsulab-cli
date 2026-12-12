//go:build connect2

package sshd

import (
	"testing"
	"time"
)

func TestMeshOwnerPrincipals(t *testing.T) {
	table, path := newTestTable(t)
	register := func() (func(), error) {
		return table.OpenMeshOwner(clientEP, serverEP, tunnelUser, testRoot, []string{tunnelDev}, []string{"alice"})
	}
	if _, err := register(); err == nil {
		t.Fatal("disabled mode")
	}
	if err := table.SetActive(true); err != nil {
		t.Fatal(err)
	}
	closeLogin, err := register()
	if err != nil {
		t.Fatal(err)
	}
	idx := Index{Enabled: true, Entries: []IndexEntry{{GrantID: "owner", UserID: tunnelUser, RootKeyID: testRoot, Accounts: []string{"alice", "other"}}}}
	check := func(dev, account, want string) {
		t.Helper()
		_, code := Decide(idx, tunnelUser+":owner:"+dev, account, time.Now(), resolveCarrier(path, clientWords))
		if code != want {
			t.Fatalf("%s: want %s, got %s", account, want, code)
		}
	}
	check(tunnelDev, "alice", ReasonActive)
	check(tunnelDev, "other", ReasonTunnelAccountMismatch)
	check("sha256:other", "alice", ReasonTunnelDeviceMismatch)
	idx.RevokedDeviceKeys = []string{tunnelDev}
	check(tunnelDev, "alice", ReasonDeviceRevoked)
	idx.RevokedDeviceKeys = nil
	closeLogin()
	check(tunnelDev, "alice", ReasonNoTunnel)
}
