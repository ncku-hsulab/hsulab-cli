package daemoncmd

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

// Host is the real machine: elevation, the service-manager command runner and the owner of the
// installation. Tests substitute a fake through hostFor.
type Host struct {
	GOOS string
	// Root prefixes every system path; empty on a real machine, a temporary directory in tests.
	Root     string
	Elevated func() bool
	Run      func(ctx context.Context, name string, args ...string) error
	// Owner is the OS account that enrolls the machine and may use the local API.
	Owner OwnerIdentity
}

// OwnerIdentity names the owner in every form the platform needs.
type OwnerIdentity struct {
	Account string
	UID     int
	SID     string
}

// hostFor builds the host for this process. Replaced in tests.
var hostFor = realHost

// realHost describes the running machine.
func realHost() (Host, error) {
	h := Host{GOOS: runtime.GOOS, Elevated: isElevated, Run: runCommand}
	owner, err := currentOwner()
	if err != nil {
		return h, err
	}
	h.Owner = owner
	return h, nil
}

// currentOwner is the invoking user. Under sudo, SUDO_UID and SUDO_USER name the real user.
func currentOwner() (OwnerIdentity, error) {
	if uid := os.Getenv("SUDO_UID"); uid != "" && os.Geteuid() == 0 {
		n, err := strconv.Atoi(uid)
		if err != nil {
			return OwnerIdentity{}, fmt.Errorf("SUDO_UID %q is not a number", uid)
		}
		return OwnerIdentity{Account: os.Getenv("SUDO_USER"), UID: n}, nil
	}
	sid, err := currentSID()
	if err != nil {
		return OwnerIdentity{}, err
	}
	account := os.Getenv("USER")
	if account == "" {
		account = os.Getenv("USERNAME")
	}
	return OwnerIdentity{Account: account, UID: os.Getuid(), SID: sid}, nil
}

func runCommand(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // fixed system tools with arguments the daemon built
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// layoutFor returns the system layout for the host.
func layoutFor(h Host) service.Layout {
	return service.LayoutFor(h.GOOS, h.Root)
}
