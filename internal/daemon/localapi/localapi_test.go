package localapi

import (
	"context"
	"testing"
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

// The allowlist is platform-neutral: Windows admits by SID in the pipe's security descriptor,
// and the unit tests of the UID rule run everywhere.
func TestAllowlistRootAndOwnerOnly(t *testing.T) {
	a := Allowlist{UIDs: []int{501}}
	if !a.Allows(0) || !a.Allows(501) {
		t.Fatal("root and the owner must be allowed")
	}
	if a.Allows(502) {
		t.Fatal("another account was allowed")
	}
}
