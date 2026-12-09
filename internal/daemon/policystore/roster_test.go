package policystore

import (
	"testing"
	"time"
)

// rosteredDirectory answers administrator status by the signed roster's rule: one administrator, through one root.
type rosteredDirectory struct {
	targetDirectory
	admin, root string
}

func (d rosteredDirectory) IsAdmin(userID, rootKeyID string) bool {
	return userID == d.admin && rootKeyID == d.root
}

// With the roster in force, a requester is an administrator only through the chain root the roster names. The same
// user ID through another root (a self-made chain) is not, and neither is anyone the roster does not list.
func TestRequesterAdminFollowsRosterRoot(t *testing.T) {
	now := time.Now().UTC()
	admin := newSigner(t)
	st := adminStore(t, admin, now)
	st.SetDirectory(rosteredDirectory{
		targetDirectory: targetDirectory{fresh: true, passkeys: map[string][]string{admin.userID: {admin.pin.ID}}},
		admin:           admin.userID, root: admin.pin.ID,
	})
	if req := st.Refresh(Requester{UserID: admin.userID, RootKeyID: admin.pin.ID}); !req.Admin {
		t.Fatal("administrator through the rostered root refused")
	}
	if req := st.Refresh(Requester{UserID: admin.userID, RootKeyID: "sha256:self-made"}); req.Admin {
		t.Fatal("administrator user ID through another root kept administrator status")
	}
	if req := st.Refresh(Requester{UserID: "99999999-9999-4999-8999-999999999999", RootKeyID: admin.pin.ID}); req.Admin {
		t.Fatal("a user the roster does not list became an administrator")
	}
}
