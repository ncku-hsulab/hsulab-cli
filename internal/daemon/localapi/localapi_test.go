package localapi

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

type fakeBackend struct{ restarted bool }

func (f *fakeBackend) Status(context.Context) (Status, error) {
	return Status{APIVersion: Version, DaemonVersion: "test", PolicyVersion: 3}, nil
}

func (f *fakeBackend) Identity(context.Context) (Identity, error) {
	return Identity{MachineKeyID: "sha256:x"}, nil
}
func (f *fakeBackend) Genesis(context.Context, GenesisRequest) (uint64, error) { return 1, nil }
func (f *fakeBackend) Restart(context.Context) error                           { f.restarted = true; return nil }

func startServer(t *testing.T, allow Allowlist) (string, context.CancelFunc) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test")
	}
	// Unix socket paths are short; keep them in a short temporary directory.
	dir, err := os.MkdirTemp("", "hsd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	ln, err := ListenUnix(path, allow)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = Serve(ctx, ln, &fakeBackend{}) }()
	return path, cancel
}

func TestOwnerCanReadStatusAndRoutesAreVersioned(t *testing.T) {
	path, _ := startServer(t, Allowlist{UIDs: []int{os.Getuid()}})
	client := NewClient(path)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var st Status
	if err := client.Get(ctx, "status", &st); err != nil {
		t.Fatal(err)
	}
	if st.PolicyVersion != 3 || st.APIVersion != Version {
		t.Fatalf("status = %+v", st)
	}
	var out struct{}
	if err := client.Get(ctx, "nope", &out); err == nil {
		t.Fatal("unknown endpoint answered")
	}
}

func TestPeerOutsideAllowlistIsRejected(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root is always allowed")
	}
	// The allowlist names an account that is not this process's, so the connection is closed.
	path, _ := startServer(t, Allowlist{UIDs: []int{os.Getuid() + 1000}})
	client := NewClient(path)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var st Status
	if err := client.Get(ctx, "status", &st); err == nil {
		t.Fatal("a peer outside the allowlist reached the API")
	}
}

func TestAllowlistRootAndOwnerOnly(t *testing.T) {
	a := Allowlist{UIDs: []int{501}}
	if !a.Allows(0) || !a.Allows(501) {
		t.Fatal("root and the owner must be allowed")
	}
	if a.Allows(502) {
		t.Fatal("another account was allowed")
	}
}
