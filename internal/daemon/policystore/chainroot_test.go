package policystore

import (
	"testing"
	"time"
)

// rootDirectory is a fresh directory whose snapshot names a chain root for some users (chainRoots). A user without an
// entry is unrestricted.
type rootDirectory struct {
	targetDirectory
	roots map[string]string
}

func (d rootDirectory) ChainRootAllowed(id, root string) bool {
	want, ok := d.roots[id]
	return !ok || want == root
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

// Without an entry for the user, the chain keeps its rights (the rule before chainRoots existed).
func TestAbsentChainRootEntryChangesNothing(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := adminStore(t, owner, now)
	st.SetDirectory(rootDirectory{targetDirectory: targetDirectory{fresh: true}, roots: map[string]string{"someone-else": "sha256:x"}})
	if req := st.Refresh(Requester{UserID: owner.userID, RootKeyID: owner.pin.ID}); !req.Owner {
		t.Fatal("an absent chainRoots entry removed owner rights")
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
