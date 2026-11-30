//go:build windows

package localapi

import (
	"context"
	"fmt"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The Windows counterpart of localapi_unix_test.go: the API is served on a named pipe whose
// security descriptor admits the test's own user, and the client dials it through the same
// dialer the CLI uses.
func TestOwnerReachesTheAPIThroughThePipe(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf(`\\.\pipe\hsulabd-test-%d`, time.Now().UnixNano())
	ln, err := listenPipeAt(name, user.User.Sid.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = Serve(ctx, ln, &fakeBackend{}) }()

	client := NewClient(name)
	cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ccancel()
	var st Status
	if err := client.Get(cctx, "status", &st); err != nil {
		t.Fatal(err)
	}
	if st.PolicyVersion != 3 || st.APIVersion != Version {
		t.Fatalf("status = %+v", st)
	}
	var out struct{}
	if err := client.Get(cctx, "nope", &out); err == nil {
		t.Fatal("unknown endpoint answered")
	}
}

// Without an owner SID there is no security descriptor to build, so no pipe may be created.
func TestPipeRequiresOwnerSID(t *testing.T) {
	if _, err := ListenPipe(""); err == nil {
		t.Fatal("a pipe was created without an owner SID")
	}
}
