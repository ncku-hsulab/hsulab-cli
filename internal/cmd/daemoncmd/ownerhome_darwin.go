package daemoncmd

import (
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

// accountName is a macOS short name; anything else is refused before it reaches dscl.
var accountName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ownerHome reads the owner's home from Directory Services. The pure-Go user lookup reads /etc/passwd only, which on
// macOS does not list ordinary accounts, and release builds have cgo off.
func ownerHome(owner OwnerIdentity) (string, error) {
	if !accountName.MatchString(owner.Account) {
		return "", fmt.Errorf("account name %q is not a short name", owner.Account)
	}
	out, err := exec.CommandContext(context.Background(), "/usr/bin/dscl", ".", "-read", "/Users/"+owner.Account, "NFSHomeDirectory").Output() //nolint:gosec // fixed tool; the account name is validated above
	if err != nil {
		return "", err
	}
	_, home, found := strings.Cut(strings.TrimSpace(string(out)), ": ")
	if !found || home == "" {
		return "", fmt.Errorf("no NFSHomeDirectory for %s", owner.Account)
	}
	return home, nil
}
