package policystore

import (
	"testing"
	"time"
)

// rootedDirectory answers administrator status by the directory's rule: one administrator, through one chain root.
type rootedDirectory struct {
	targetDirectory
	admin, root string
}

func (d rootedDirectory) IsAdmin(userID, rootKeyID string) bool {
	return userID == d.admin && rootKeyID == d.root
}

// A requester is an administrator only through the chain root the directory lists. The same user ID through another
// root (a self-made chain) is not, and neither is anyone the directory does not list as an administrator.
func TestRequesterAdminFollowsChainRoot(t *testing.T) {
	now := time.Now().UTC()
	admin := newSigner(t)
	st := adminStore(t, admin, now)
	st.SetDirectory(rootedDirectory{
		targetDirectory: targetDirectory{fresh: true, passkeys: map[string][]string{admin.userID: {admin.pin.ID}}},
		admin:           admin.userID, root: admin.pin.ID,
	})
	if req := st.Refresh(Requester{UserID: admin.userID, RootKeyID: admin.pin.ID}); !req.Admin {
		t.Fatal("administrator through the listed root refused")
	}
	if req := st.Refresh(Requester{UserID: admin.userID, RootKeyID: "sha256:self-made"}); req.Admin {
		t.Fatal("administrator user ID through another root kept administrator status")
	}
	if req := st.Refresh(Requester{UserID: "99999999-9999-4999-8999-999999999999", RootKeyID: admin.pin.ID}); req.Admin {
		t.Fatal("a user the directory does not list became an administrator")
	}
}
