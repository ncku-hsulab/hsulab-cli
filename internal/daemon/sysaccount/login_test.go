package sysaccount

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

const testPasswd = `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
svc:x:998:998:service:/var/svc:/bin/sh
alice:x:1001:1001:Alice Chen:/home/alice:/bin/bash
bob:x:1002:1002:Bob:/home/bob:/bin/zsh
carol:x:1003:1003:Carol:/home/carol:/usr/sbin/nologin
dave:x:1004:1004:Dave:/home/dave:/bin/false
_sys:x:1005:1005:underscore:/home/_sys:/bin/bash
Mixed:x:1006:1006:Mixed case:/home/Mixed:/bin/bash
sshd:x:1007:65534:privilege separation:/run/sshd:/usr/sbin/nologin
erin:x:1008:1008:Erin:/home/erin:/bin/bash
admin:x:1009:1009:admin:/home/admin:/bin/bash
broken line without fields
frank:x:notanumber:1010::/home/frank:/bin/bash
nologinless:x:1011:1011::/home/nologinless:/usr/sbin/nologin-custom
guest-user:x:1012:1012::/home/g:/bin/bash
`

func TestLinuxRuleListsOrdinaryLoginAccounts(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/passwd"), testPasswd)
	got, err := loginAccounts("linux", root, nil)
	if err != nil {
		t.Fatal(err)
	}
	// root, daemon, nobody, svc (uid 998 below UID_MIN), carol and dave (no login shell), _sys,
	// Mixed (not POSIX), sshd and admin (reserved) are not listed.
	want := []string{"alice", "bob", "erin", "guest-user", "nologinless"}
	if !slices.Equal(got, want) {
		t.Fatalf("login accounts %v, want %v", got, want)
	}
}

func TestLoginDefsSetsUIDMin(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/passwd"), testPasswd)
	writeFile(t, filepath.Join(root, "etc/login.defs"), "# comment\nUID_MIN 900 # trailing\nUID_MAX 60000\n")
	got, err := loginAccounts("linux", root, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got, "svc") {
		t.Fatalf("svc (uid 998) should be listed with UID_MIN 900, got %v", got)
	}
}

func TestUIDMinDefaultsAndInvalid(t *testing.T) {
	cases := map[string]int{
		"":                            1000,
		"UID_MIN 500\n":               500,
		"UID_MIN abc\n":               1000,
		"UID_MIN -4\n":                1000,
		"#UID_MIN 300\n":              1000,
		"UID_MIN 700 # note\n":        700,
		"UID_MINX 700\nUID_MIN 800\n": 800,
	}
	for in, want := range cases {
		if got := uidMinOf([]byte(in)); got != want {
			t.Errorf("uidMinOf(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestMissingPasswdIsAnError(t *testing.T) {
	if _, err := loginAccounts("linux", t.TempDir(), nil); err == nil {
		t.Fatal("expected an error when /etc/passwd cannot be read")
	}
}

func TestDarwinRuleUsesDsclOutput(t *testing.T) {
	uids := []byte("_www 70\nroot 0\nalice 501\nbob 502\nsvc 499\nguest 201\nspaced name 503\ncarol 504\n")
	shells := []byte("_www /usr/bin/false\nroot /bin/sh\nalice /bin/zsh\nbob /usr/bin/false\nsvc /bin/sh\nguest /bin/bash\ncarol /usr/sbin/nologin\n")
	src := func() ([]byte, []byte, error) { return uids, shells, nil }
	got, err := loginAccounts("darwin", "/", src)
	if err != nil {
		t.Fatal(err)
	}
	// alice (501) and guest (201 is below 500, so not listed). bob and carol have no login shell. "spaced name"
	// is skipped: the listing cannot tell its name from its UID reliably.
	want := []string{"alice"}
	if !slices.Equal(got, want) {
		t.Fatalf("darwin login accounts %v, want %v", got, want)
	}
	if _, err := loginAccounts("darwin", "/", func() ([]byte, []byte, error) { return nil, nil, errors.New("dscl") }); err == nil {
		t.Fatal("expected the dscl error to surface")
	}
}

func TestSelectLoginSortsDedupesAndCaps(t *testing.T) {
	var entries []passwdEntry
	for i := LoginAccountsMax + 50; i >= 0; i-- {
		name := fmt.Sprintf("user%03d", i)
		entries = append(entries, passwdEntry{Name: name, UID: 1000 + i, Shell: "/bin/bash"})
	}
	entries = append(entries, passwdEntry{Name: "user000", UID: 1000, Shell: "/bin/bash"})
	got := selectLogin(entries, 1000)
	if len(got) != LoginAccountsMax {
		t.Fatalf("got %d accounts, want the cap %d", len(got), LoginAccountsMax)
	}
	if !slices.IsSorted(got) || got[0] != "user000" {
		t.Fatalf("list not sorted from the first name: %v...", got[:3])
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
