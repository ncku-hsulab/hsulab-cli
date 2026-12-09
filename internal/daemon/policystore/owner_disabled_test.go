package policystore

import (
	"testing"
	"time"
)

// disabledDirectory is a directory whose latest verified snapshot lists one user as not ACTIVE.
type disabledDirectory struct {
	targetDirectory
	disabled string
}

func (d disabledDirectory) UserDisabled(id string) bool { return id == d.disabled }

// A disabled user loses owner rights even when the directory snapshot is stale and the signed policy still pins the
// signer (M1). An ACTIVE owner keeps them in the same setup.
func TestDisabledOwnerLosesOwnerRightsEvenWhenStale(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := adminStore(t, owner, now)
	active := disabledDirectory{targetDirectory: targetDirectory{fresh: false}}
	st.SetDirectory(active)
	if req := st.Refresh(Requester{UserID: owner.userID, RootKeyID: owner.pin.ID}); !req.Owner {
		t.Fatal("the pinned owner lost owner rights without a disabled user")
	}
	if !st.OwnerActive(owner.userID) {
		t.Fatal("an ACTIVE owner is reported as inactive")
	}
	st.SetDirectory(disabledDirectory{targetDirectory: targetDirectory{fresh: false}, disabled: owner.userID})
	if req := st.Refresh(Requester{UserID: owner.userID, RootKeyID: owner.pin.ID}); req.Owner {
		t.Fatal("a disabled owner kept owner rights on a stale snapshot")
	}
	if st.OwnerActive(owner.userID) {
		t.Fatal("a disabled owner is reported as active")
	}
}
