package policystore

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// fakeDirectory answers for every user: the same roles and admin status, and passkeys as their signing Passkeys.
type fakeDirectory struct {
	roles    []string
	admin    bool
	ok       bool
	passkeys []string
}

func (f fakeDirectory) Member(string) ([]string, bool) { return f.roles, f.ok }

// IsAdmin: every user is an administrator while admin is set, through one of the passkeys.
func (f fakeDirectory) IsAdmin(_ string, root string) bool {
	return f.admin && f.PasskeyBound("", root)
}

func (fakeDirectory) AdminChains() ([]policy.SignerChain, time.Time, bool) {
	return nil, time.Time{}, false
}
func (f fakeDirectory) ChainRootCurrent(string, string) bool { return f.ok }
func (fakeDirectory) ChainRootReplaced(string, string) bool  { return false }
func (fakeDirectory) UserDisabled(string) bool               { return false }
func (fakeDirectory) Username(string) (string, bool)         { return "", false }

func (f fakeDirectory) PasskeyBound(_ string, root string) bool {
	return f.ok && slices.Contains(f.passkeys, root)
}

func (f fakeDirectory) PasskeyKeyIDs(string) ([]string, bool) { return f.passkeys, f.ok }

// FreshUntil: a fresh snapshot lasts an hour here (directory.Cache reports the real bound).
func (f fakeDirectory) FreshUntil() (time.Time, bool) { return time.Now().Add(time.Hour), f.ok }

const labRole = "cccccccc-1111-4111-8111-111111111111"

func TestRoleGrantAndAdminFromDirectory(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	v1 := owner.approval(t, baseDoc(owner, 1, "", now))
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, now); err != nil {
		t.Fatal(err)
	}
	doc2 := baseDoc(owner, 2, headOf(t, v1), now)
	doc2.AdminsAllowed.Tunnel = true
	doc2.Grants = []policy.Grant{{ID: g3ID, Grantee: policy.Grantee{Type: "role", ID: labRole}, Permissions: []string{"FORWARD"}, SSHAccounts: []string{}}}
	if _, err := st.Accept(owner.envelope(t, doc2), now); err != nil {
		t.Fatal(err)
	}
	// No fresh snapshot: the role grant fails closed, and there is no admin status.
	req := Requester{UserID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", RootKeyID: testRoot, Roles: nil}
	if d := st.Authorize(now, req, KindForward, Target{Service: "db", Port: 5432, GrantID: g3ID}); d.Allowed {
		t.Fatal("role grant without a directory matched")
	}
	// With the directory: the member's roles match the role grant, and admin status opens the admin
	// pseudo-grant.
	st.SetDirectory(fakeDirectory{roles: []string{labRole}, admin: true, ok: true})
	member := Requester{UserID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", RootKeyID: testRoot, Roles: []string{labRole}, Admin: true}
	if d := st.Authorize(now, member, KindForward, Target{Service: "db", Port: 5432, GrantID: g3ID}); !d.Allowed {
		t.Fatalf("role member refused: %s", d.Reason)
	}
	if d := st.Authorize(now, member, KindForward, Target{Service: "db", Port: 5432, GrantID: GrantAdmin}); !d.Allowed {
		t.Fatalf("admin refused: %s", d.Reason)
	}
	// disable_admins takes the admin pseudo-grant away again.
	if _, err := st.ApplyReductions([]Reduction{{Seq: 1, Kind: "disable_admins", ServerTime: now}}); err != nil {
		t.Fatal(err)
	}
	if d := st.Authorize(now, member, KindForward, Target{Service: "db", Port: 5432, GrantID: GrantAdmin}); d.Allowed {
		t.Fatal("admin allowed after disable_admins")
	}
}

// VerifyRequester takes roles and admin status from the directory, so a device proof is enough to
// match role grants once the Portal snapshot says so.
func TestVerifyRequesterReadsDirectory(t *testing.T) {
	f := newProofFixture(t)
	f.st.SetDirectory(fakeDirectory{roles: []string{labRole}, admin: true, ok: true, passkeys: []string{f.owner.pin.ID}})
	req, err := f.st.VerifyRequester(f.proof, f.noise)
	if err != nil {
		t.Fatal(err)
	}
	if !req.Admin || len(req.Roles) != 1 || req.Roles[0] != labRole {
		t.Fatalf("requester = %+v, want roles and admin from the directory", req)
	}
	f.st.SetDirectory(fakeDirectory{ok: false, passkeys: []string{f.owner.pin.ID}})
	if req, _ := f.st.VerifyRequester(f.proof, f.noise); req.Admin || len(req.Roles) != 0 {
		t.Fatal("requester kept roles after the snapshot went stale")
	}
}
