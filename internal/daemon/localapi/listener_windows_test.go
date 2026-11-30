//go:build windows

package localapi

import (
	"fmt"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// testListener listens on a private named pipe that admits the test's own user; the client dials
// it through the same dialer the CLI uses.
func testListener(t *testing.T) (net.Listener, string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf(`\\.\pipe\hsulabd-test-%d`, time.Now().UnixNano())
	ln, err := listenPipeAt(name, user.User.Sid.String())
	if err != nil {
		t.Fatal(err)
	}
	return ln, name
}
