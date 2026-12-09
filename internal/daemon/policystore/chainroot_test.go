package policystore

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// rootDirectory is a directory whose snapshot names a chain root for some users (chainRoots).
type rootDirectory struct {
	targetDirectory
	roots map[string]string
}

func (d rootDirectory) ChainRootCurrent(id, root string) bool {
	want, ok := d.roots[id]
	return d.fresh && ok && want == root
}

func (d rootDirectory) ChainRootReplaced(id, root string) bool {
	want, ok := d.roots[id]
	return ok && want != root
}

// A reset replaces the person's chain root in Portal. The old root stays pinned on the personal machine, but it no
// longer proves the owner: the chain grants nothing, and the new root is not pinned, so nothing is granted.
func TestResetDropsOldRootOwnerOnPersonalMachine(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := adminStore(t, owner, now)
	if req := st.Refresh(Requester{UserID: owner.userID, RootKeyID: owner.pin.ID}); !req.Owner {
		t.Fatal("the pinned owner lacks owner rights before any reset")
	}
	st.SetDirectory(rootDirectory{
		targetDirectory: targetDirectory{fresh: true, passkeys: map[string][]string{owner.userID: {"sha256:new"}}},
		roots:           map[string]string{owner.userID: "sha256:new"},
	})
	req := st.Refresh(Requester{UserID: owner.userID, RootKeyID: owner.pin.ID})
	if req.Owner || req.Admin || req.UserID != "" || req.RootKeyID != "" || len(req.Roles) != 0 {
		t.Fatalf("the reset chain kept rights: %+v", req)
	}
	if d := st.Authorize(now, req, KindForward, Target{Service: "any"}); d.Allowed {
		t.Fatal("a reset chain was allowed through")
	}
}

// The owner's chain is pinned by the signed policy: without a chainRoots entry (or without a fresh snapshot) it keeps
// owner rights. Only a listed, different root takes them away.
func TestAbsentChainRootEntryKeepsThePinnedOwner(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := adminStore(t, owner, now)
	st.SetDirectory(rootDirectory{targetDirectory: targetDirectory{fresh: false}, roots: map[string]string{"someone-else": "sha256:x"}})
	if req := st.Refresh(Requester{UserID: owner.userID, RootKeyID: owner.pin.ID}); !req.Owner {
		t.Fatal("an absent chainRoots entry removed owner rights")
	}
}

// A user grant needs the grantee's current root in a fresh snapshot (M1): a stale snapshot, a user the snapshot does
// not list, or another root refuses it.
func TestUserGrantNeedsCurrentChainRoot(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	v1 := owner.approval(t, baseDoc(owner, 1, "", now))
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, now); err != nil {
		t.Fatal(err)
	}
	user := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	doc := baseDoc(owner, 2, headOf(t, v1), now)
	doc.Grants = []policy.Grant{{ID: g1ID, Grantee: policy.Grantee{Type: "user", ID: user, ChainRootKeyID: testRoot}, Permissions: []string{"FORWARD"}, SSHAccounts: []string{}}}
	if _, err := st.Accept(owner.envelope(t, doc), now); err != nil {
		t.Fatal(err)
	}
	who := Requester{UserID: user, RootKeyID: testRoot}
	target := Target{Service: "db", Port: 5432, GrantID: g1ID}
	for _, c := range []struct {
		name string
		dir  rootDirectory
		want bool
	}{
		{"current root, fresh", rootDirectory{targetDirectory: targetDirectory{fresh: true}, roots: map[string]string{user: testRoot}}, true},
		{"current root, stale", rootDirectory{targetDirectory: targetDirectory{fresh: false}, roots: map[string]string{user: testRoot}}, false},
		{"user not listed", rootDirectory{targetDirectory: targetDirectory{fresh: true}, roots: map[string]string{}}, false},
		{"root replaced", rootDirectory{targetDirectory: targetDirectory{fresh: true}, roots: map[string]string{user: "sha256:new"}}, false},
	} {
		st.SetDirectory(c.dir)
		if d := st.Authorize(now, who, KindForward, target); d.Allowed != c.want {
			t.Errorf("%s: allowed=%v (%s), want %v", c.name, d.Allowed, d.Reason, c.want)
		}
	}
}

// A chain root that matches the snapshot keeps its rights.
func TestMatchingChainRootKeepsRights(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := adminStore(t, owner, now)
	st.SetDirectory(rootDirectory{
		targetDirectory: targetDirectory{fresh: true, passkeys: map[string][]string{owner.userID: {owner.pin.ID}}},
		roots:           map[string]string{owner.userID: owner.pin.ID},
	})
	if req := st.Refresh(Requester{UserID: owner.userID, RootKeyID: owner.pin.ID}); !req.Owner {
		t.Fatal("a matching chain root lost owner rights")
	}
}
