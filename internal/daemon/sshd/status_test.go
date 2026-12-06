package sshd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sysaccount"
)

func TestSshdStatus(t *testing.T) {
	root := t.TempDir()
	lookup := func(name string) sysaccount.Presence {
		switch name {
		case "alice":
			return sysaccount.Presence{Exists: true}
		case "daemon":
			return sysaccount.Presence{Exists: true, System: true}
		}
		return sysaccount.Presence{}
	}
	render := func(st *controlv1.SshdStatus) []string {
		var out []string
		for _, a := range st.GetAccounts() {
			out = append(out, a.GetUsername()+map[bool]string{true: "+", false: "-"}[a.GetExists()]+map[bool]string{true: "s", false: ""}[a.GetSystem()])
		}
		return out
	}

	w := newWorld(t, sshOn, func(o owner) []policy.Grant {
		return []policy.Grant{userGrant(fxGrantID, o, []string{"alice", "daemon"}, "")}
	})
	src := StatusSource{
		Paths: Paths{Root: root}, Policy: w.store, Lookup: lookup, Dial: func() bool { return false },
		Usernames: func(string) (string, bool) { return "carol", true },
	}
	st := src.Status()
	if st.GetListening() || st.GetHostKeys() {
		t.Fatalf("flags %v", st)
	}
	// The owner is mapped, so no default is listed.
	if got, want := render(st), []string{"alice+", "bob-", "daemon+s"}; !equal(got, want) {
		t.Fatalf("accounts %v, want %v", got, want)
	}

	if err := os.MkdirAll(filepath.Join(root, "etc/ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/ssh/ssh_host_ed25519_key.pub"), []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	w2 := newWorld(t, sshNoMap, func(owner) []policy.Grant { return []policy.Grant{} })
	src = StatusSource{
		Paths: Paths{Root: root}, Policy: w2.store, Lookup: lookup, Dial: func() bool { return true },
		Usernames: func(string) (string, bool) { return "carol", true },
	}
	st = src.Status()
	if !st.GetListening() || !st.GetHostKeys() {
		t.Fatalf("flags %v", st)
	}
	if got, want := render(st), []string{"carol-"}; !equal(got, want) {
		t.Fatalf("accounts %v, want %v", got, want)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
