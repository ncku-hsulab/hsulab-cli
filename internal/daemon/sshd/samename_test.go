package sshd

import (
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// sshNoMap turns Portal-certificate SSH on with an empty account map.
func sshNoMap(owner) policy.SSHPolicy {
	return policy.SSHPolicy{Enabled: true, PortalCert: true, AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}}
}

// fakeDir is a fresh directory that knows one user.
type fakeDir struct {
	userID, username string
}

func (d fakeDir) Member(id string) ([]string, bool) { return nil, id == d.userID }

func (fakeDir) IsAdmin(string, string) bool                          { return false }
func (fakeDir) AdminChains() ([]policy.SignerChain, time.Time, bool) { return nil, time.Time{}, false }
func (fakeDir) ChainRootCurrent(string, string) bool                 { return true }
func (fakeDir) ChainRootReplaced(string, string) bool                { return false }
func (fakeDir) UserDisabled(string) bool                             { return false }

// FreshUntil: the same-name test directory is fresh for an hour.
func (d fakeDir) FreshUntil() (time.Time, bool) { return time.Now().Add(time.Hour), true }

// PasskeyBound trusts every root: the same-name default tests do not exercise Passkey binding.
func (d fakeDir) PasskeyBound(string, string) bool { return true }

func (d fakeDir) PasskeyKeyIDs(string) ([]string, bool) { return nil, true }
func (d fakeDir) Username(id string) (string, bool) {
	return d.username, id == d.userID && d.username != ""
}

// TestSameNameDefaultIndex covers the same-name default in the principals index (PROTOCOL.md 12.5).
func TestSameNameDefaultIndex(t *testing.T) {
	entryAccounts := func(idx Index, grantID string) []string {
		for _, e := range idx.Entries {
			if e.GrantID == grantID {
				return e.Accounts
			}
		}
		return nil
	}
	noGrants := func(owner) []policy.Grant { return []policy.Grant{} }
	setup := func(t *testing.T, sshFor func(owner) policy.SSHPolicy, grants func(owner) []policy.Grant, username string, system bool) world {
		t.Helper()
		w := newWorld(t, sshFor, grants)
		if username != "" {
			w.store.SetDirectory(fakeDir{userID: w.owner.userID, username: username})
		}
		w.store.SetSystemAccountCheck(func(string) bool { return system })
		return w
	}

	t.Run("owner gets the username", func(t *testing.T) {
		w := setup(t, sshNoMap, noGrants, "carol", false)
		idx, _ := BuildIndex(w.store, time.Now())
		if got := entryAccounts(idx, policystore.GrantOwner); !slices.Equal(got, []string{"carol"}) {
			t.Fatalf("owner accounts %v", got)
		}
		if mapped, _ := BuildMappedIndex(w.store, time.Now()); len(mapped.Entries) != 0 {
			t.Fatalf("mapped index used the default: %+v", mapped.Entries)
		}
	})
	t.Run("explicit map replaces it", func(t *testing.T) {
		w := setup(t, sshOn, noGrants, "carol", false)
		idx, _ := BuildIndex(w.store, time.Now())
		if got := entryAccounts(idx, policystore.GrantOwner); !slices.Equal(got, []string{"alice", "bob"}) {
			t.Fatalf("owner accounts %v", got)
		}
	})
	t.Run("system account never maps", func(t *testing.T) {
		w := setup(t, sshNoMap, noGrants, "carol", true)
		idx, _ := BuildIndex(w.store, time.Now())
		if got := entryAccounts(idx, policystore.GrantOwner); got != nil {
			t.Fatalf("owner accounts %v, want none", got)
		}
	})
	t.Run("reserved username never maps", func(t *testing.T) {
		w := setup(t, sshNoMap, noGrants, "root", false)
		idx, _ := BuildIndex(w.store, time.Now())
		if got := entryAccounts(idx, policystore.GrantOwner); got != nil {
			t.Fatalf("owner accounts %v, want none", got)
		}
	})
	t.Run("no directory fails closed", func(t *testing.T) {
		w := setup(t, sshNoMap, noGrants, "", false)
		idx, _ := BuildIndex(w.store, time.Now())
		if got := entryAccounts(idx, policystore.GrantOwner); got != nil {
			t.Fatalf("owner accounts %v, want none", got)
		}
	})
	t.Run("grants", func(t *testing.T) {
		w := setup(t, sshNoMap, func(o owner) []policy.Grant {
			return []policy.Grant{userGrant(fxGrantID, o, nil, ""), userGrant(fxGrantID2, o, []string{"other"}, "")}
		}, "carol", false)
		idx, _ := BuildIndex(w.store, time.Now())
		if got := entryAccounts(idx, fxGrantID); !slices.Equal(got, []string{"carol"}) {
			t.Fatalf("open grant accounts %v", got)
		}
		if got := entryAccounts(idx, fxGrantID2); got != nil {
			t.Fatalf("narrowed grant accounts %v, want none", got)
		}
		if err := (Gate{Policy: w.store}).Allow(time.Now(), w.requester(t), fxGrantID, "carol"); err != nil {
			t.Fatalf("gate refused the default: %v", err)
		}
		if mapped, _ := BuildMappedIndex(w.store, time.Now()); len(mapped.Entries) != 0 {
			t.Fatalf("mapped index used the default: %+v", mapped.Entries)
		}
	})
}
