package sshd

import (
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// adminsMay sets the owner-signed administrator accounts of a personal machine.
func adminsMay(accounts ...string) func(*policy.MachinePolicy) {
	return func(doc *policy.MachinePolicy) {
		doc.AdminsAllowed = policy.AdminsAllowed{SSHAccounts: append([]string{}, accounts...)}
	}
}

// TestBoundTunnelFollowsItsAccount (PROTOCOL.md 12.28): a tunnel bound to an account is allowed exactly while its
// source lets the requester log in as that account. Closing root ends (admin, root) only; an administrator's
// accounts are nothing to a requester who is not one; a grant is never widened by the administrators' list.
func TestBoundTunnelFollowsItsAccount(t *testing.T) {
	now := time.Now()
	withRoot := newWorld(t, sshOn, grantAlice, adminsMay("alice", policy.RootAccount))
	noRoot := newWorld(t, sshOn, grantAlice, adminsMay("alice"))
	closed := newWorld(t, sshOn, grantAlice, adminsMay())

	admin := func(w world) policystore.Requester {
		req := w.requester(t)
		req.Admin = true
		return req
	}
	cases := []struct {
		name    string
		w       world
		req     policystore.Requester
		grant   string
		account string
		want    string
	}{
		{"admin root, root on", withRoot, admin(withRoot), policystore.GrantAdmin, "root", ""},
		{"admin root, root closed", noRoot, admin(noRoot), policystore.GrantAdmin, "root", "account_not_allowed"},
		{"admin alice survives root closed", noRoot, admin(noRoot), policystore.GrantAdmin, "alice", ""},
		{"admin SSH closed", closed, admin(closed), policystore.GrantAdmin, "alice", "not_admin"},
		{"not an administrator", withRoot, withRoot.requester(t), policystore.GrantAdmin, "root", "not_admin"},
		{"grant keeps its own account", closed, closed.requester(t), fxGrantID, "alice", ""},
		{"grant never gets the admins' root", withRoot, admin(withRoot), fxGrantID, "root", "account_not_allowed"},
		{"bad account name", withRoot, admin(withRoot), policystore.GrantAdmin, "Root;", "account_invalid"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := Gate{Policy: c.w.store}.Allow(now, c.req, c.grant, c.account)
			got := ""
			if err != nil {
				got = err.Error()
			}
			if got != c.want {
				t.Fatalf("Allow = %q, want %q", got, c.want)
			}
		})
	}
}

// TestUnboundTunnelAccounts: a tunnel from a client before v0.20.0 names no account. Accounts is what it records at
// open; a recheck compares it with the current list, so closing root changes the administrators' list and the
// unbound admin tunnel closes (conservative), while an individual grant's list does not change.
func TestUnboundTunnelAccounts(t *testing.T) {
	now := time.Now()
	withRoot := newWorld(t, sshOn, grantAlice, adminsMay("alice", policy.RootAccount))
	noRoot := newWorld(t, sshOn, grantAlice, adminsMay("alice"))
	reqA, reqB := withRoot.requester(t), noRoot.requester(t)
	reqA.Admin, reqB.Admin = true, true
	before := Gate{Policy: withRoot.store}.Accounts(now, reqA, policystore.GrantAdmin)
	after := Gate{Policy: noRoot.store}.Accounts(now, reqB, policystore.GrantAdmin)
	if !slices.Equal(before, []string{"alice", "root"}) || !slices.Equal(after, []string{"alice"}) {
		t.Fatalf("admin accounts before %v, after %v", before, after)
	}
	if got := (Gate{Policy: noRoot.store}).Accounts(now, noRoot.requester(t), policystore.GrantAdmin); len(got) != 0 {
		t.Fatalf("a non-administrator gets %v", got)
	}
	if got := (Gate{Policy: noRoot.store}).Accounts(now, reqB, fxGrantID); !slices.Equal(got, []string{"alice"}) {
		t.Fatalf("grant accounts %v", got)
	}
	if got := (Gate{Policy: noRoot.store}).Accounts(now, reqB, policystore.GrantOwner); got != nil {
		t.Fatalf("owner accounts %v, want none recorded", got)
	}
}

// TestDecideBindsTheTunnelAccount: the principals helper accepts only the login a bound tunnel was opened for, so a
// tunnel kept open for alice never carries a root login.
func TestDecideBindsTheTunnelAccount(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	user := "11111111-1111-4111-8111-111111111111"
	key := user + ":g-active:sha256:aa"
	idx := testIndex(true)
	for _, c := range []struct {
		bound, login, want string
	}{
		{"alice", "alice", ReasonActive},
		{"", "alice", ReasonActive},
		{"root", "alice", ReasonTunnelAccountMismatch},
	} {
		carrier := carrierFor(key, testRoot)
		carrier.Entry.Account = c.bound
		if _, code := Decide(idx, key, c.login, now, carrier); code != c.want {
			t.Fatalf("bound %q, login %q: %q, want %q", c.bound, c.login, code, c.want)
		}
	}
}

func TestParseRootLogin(t *testing.T) {
	for out, want := range map[string]controlv1.SshdStatus_RootLogin{
		"port 22\npermitrootlogin prohibit-password\n": controlv1.SshdStatus_ROOT_LOGIN_ALLOWED,
		"permitrootlogin without-password":             controlv1.SshdStatus_ROOT_LOGIN_ALLOWED,
		"permitrootlogin yes":                          controlv1.SshdStatus_ROOT_LOGIN_ALLOWED,
		"permitrootlogin no":                           controlv1.SshdStatus_ROOT_LOGIN_REFUSED,
		"permitrootlogin forced-commands-only":         controlv1.SshdStatus_ROOT_LOGIN_REFUSED,
		"port 22":                                      controlv1.SshdStatus_ROOT_LOGIN_UNSPECIFIED,
		"permitrootlogin maybe":                        controlv1.SshdStatus_ROOT_LOGIN_UNSPECIFIED,
	} {
		if got := parseRootLogin(out); got != want {
			t.Fatalf("%q: %v, want %v", out, got, want)
		}
	}
}

// TestReadRootLoginAsksForRoot: the query names a root login from this machine, and a failed run offers nothing.
func TestReadRootLoginAsksForRoot(t *testing.T) {
	r := &fakeRunner{output: map[string]string{"sshd -T -C user=root,host=localhost,addr=127.0.0.1": "permitrootlogin prohibit-password\n"}}
	if got := ReadRootLogin(t.Context(), r); got != controlv1.SshdStatus_ROOT_LOGIN_ALLOWED {
		t.Fatalf("got %v", got)
	}
	if got := ReadRootLogin(t.Context(), &fakeRunner{}); got != controlv1.SshdStatus_ROOT_LOGIN_UNSPECIFIED {
		t.Fatalf("no output: %v", got)
	}
}
