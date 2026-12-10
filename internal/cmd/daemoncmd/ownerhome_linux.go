package daemoncmd

import (
	"os/user"
	"strconv"
)

// ownerHome is the owner's home from the account database.
func ownerHome(owner OwnerIdentity) (string, error) {
	u, err := user.LookupId(strconv.Itoa(owner.UID))
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}
