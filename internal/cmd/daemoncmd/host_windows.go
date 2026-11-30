//go:build windows

package daemoncmd

import (
	"errors"

	"golang.org/x/sys/windows"
)

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// currentSID returns the SID of the invoking user, the owner the pipe ACL admits.
func currentSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", errors.Join(errors.New("read the current user's SID"), err)
	}
	return user.User.Sid.String(), nil
}
