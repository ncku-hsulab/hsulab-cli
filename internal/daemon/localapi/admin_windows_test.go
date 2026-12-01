//go:build windows

package localapi

import (
	"context"
	"fmt"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// isRoot reports whether this test process is elevated: an elevated token is the administrator, so the
// owner-without-administrator case does not apply.
func isRoot() bool { return windows.GetCurrentProcessToken().IsElevated() }

func currentUID() int { return 0 }

// startResetServer serves the reset-capable backend on a private named pipe that admits this test's own user.
func startResetServer(t *testing.T, _ Allowlist) (string, context.CancelFunc) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf(`\\.\pipe\hsulabd-admin-test-%d`, time.Now().UnixNano())
	ln, err := listenPipeAt(name, user.User.Sid.String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = Serve(ctx, ln, &resetBackend{fakeBackend: &fakeBackend{}}) }()
	return name, cancel
}
