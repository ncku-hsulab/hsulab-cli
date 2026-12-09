package sshd

import (
	"path/filepath"
	"testing"
	"time"
)

// After WriteDenyAll the helper refuses an entry that the earlier index allowed (M-3).
func TestWriteDenyAllRefusesPreviouslyAllowedLogin(t *testing.T) {
	p := Paths{Root: t.TempDir()}
	before := Index{Version: IndexVersion, MachineID: "m", Enabled: true, Entries: []IndexEntry{
		{GrantID: "admin", UserID: "u1", Accounts: []string{"alice"}},
	}}
	if _, err := WriteIndex(p.Index(), before); err != nil {
		t.Fatal(err)
	}
	if err := WriteDenyAll(p, "m"); err != nil {
		t.Fatal(err)
	}
	idx, err := ReadIndex(p.Index())
	if err != nil {
		t.Fatal(err)
	}
	accounts, code := Decide(idx, "u1:admin:sha256:dev", "alice", time.Now(), Carrier{Reason: ReasonMissingEndpoint})
	if len(accounts) != 0 || code != ReasonDisabled {
		t.Fatalf("login after deny-all = %v %q, want refused as disabled", accounts, code)
	}
	if _, err := ReadTunnels(filepath.Join(p.Root, TunnelsFile)); err != nil {
		t.Fatalf("tunnel table after deny-all unreadable: %v", err)
	}
}
