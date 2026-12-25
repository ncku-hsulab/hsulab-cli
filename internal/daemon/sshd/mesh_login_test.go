//go:build connect2

package sshd

import (
	"runtime"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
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
	check := func(carrier Carrier, dev, account, want string) {
		t.Helper()
		_, code := Decide(idx, tunnelUser+":owner:"+dev, account, time.Now(), carrier)
		if code != want {
			t.Fatalf("%s: want %s, got %s", account, want, code)
		}
	}
	carrier := resolveCarrier(path, clientWords)
	if runtime.GOOS == "windows" {
		// Windows has no principals helper or process-start lookup. Its real
		// resolver must deny access. Exercise the account and key checks
		// separately against the entry actually published by OpenMeshOwner.
		check(carrier, tunnelDev, "alice", ReasonTunnelStale)
		f, err := ReadTunnels(path)
		if err != nil || len(f.Tunnels) != 1 || f.Tunnels[0].Client != clientEP || f.Tunnels[0].Server != serverEP {
			t.Fatalf("expected one published mesh tunnel: %v", err)
		}
		carrier = Carrier{Entry: f.Tunnels[0]}
	}
	check(carrier, tunnelDev, "alice", ReasonActive)
	check(carrier, tunnelDev, "other", ReasonTunnelAccountMismatch)
	check(carrier, "sha256:other", "alice", ReasonTunnelDeviceMismatch)
	idx.RevokedDeviceKeys = policy.Revocations{tunnelUser: {tunnelDev: {}}}
	check(carrier, tunnelDev, "alice", ReasonDeviceRevoked)
	idx.RevokedDeviceKeys = nil
	closeLogin()
	f, err := ReadTunnels(path)
	if err != nil || len(f.Tunnels) != 0 {
		t.Fatalf("mesh tunnel not removed: %v", err)
	}
	want := ReasonNoTunnel
	if runtime.GOOS == "windows" {
		want = ReasonTunnelStale
	}
	check(resolveCarrier(path, clientWords), tunnelDev, "alice", want)
}
