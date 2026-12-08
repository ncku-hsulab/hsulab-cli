package sshd

import (
	"errors"
	"slices"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestSshdStatusReportsLoginAccounts(t *testing.T) {
	w := newWorld(t, sshNoMap, func(owner) []policy.Grant { return []policy.Grant{} })
	src := StatusSource{
		Paths: Paths{Root: t.TempDir()}, Policy: w.store, Dial: func() bool { return false },
		LoginAccounts: func() ([]string, error) { return []string{"alice", "bob"}, nil },
	}
	st := src.Status()
	if !st.GetLoginAccountsReported() || !slices.Equal(st.GetLoginAccounts(), []string{"alice", "bob"}) {
		t.Fatalf("login accounts %v reported %v", st.GetLoginAccounts(), st.GetLoginAccountsReported())
	}

	// An unreadable account database is not reported as an empty list: the flag stays false.
	src.LoginAccounts = func() ([]string, error) { return nil, errors.New("no passwd") }
	st = src.Status()
	if st.GetLoginAccountsReported() || len(st.GetLoginAccounts()) != 0 {
		t.Fatalf("an unreadable database must report nothing: %v", st)
	}
}
