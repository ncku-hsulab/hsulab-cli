package forward

import (
	"context"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// Only the owner account may have hsulabd open an owner port, and only on a machine the owner may open: a machine the
// view lists as the owner's, or one the owner named outside the view. Every other caller gets forbidden, and nothing
// is bound.
func TestOwnerPortListenerNeedsTheOwnerAndTheMachine(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, _ := newClient(t, Self{}, fn, nw, time.Now)
	if err := m.SetAccess(context.Background(), []Machine{
		{ID: "m-owned", Name: "owned", Owner: true, GrantID: policystore.GrantOwner},
		{ID: "m-shared", Name: "shared", Owner: false, GrantID: "g1"},
	}); err != nil {
		t.Fatal(err)
	}
	req := localapi.ConnectPortRequest{MachineID: "m-owned", Port: 22}

	for name, c := range map[string]struct {
		ctx context.Context
		req localapi.ConnectPortRequest
	}{
		"another account on its own machine": {otherCtx, req},
		"root on the owner's machine":        {rootCtx, req},
		"no peer at all":                     {context.Background(), req},
		"owner on a shared machine":          {ownerCtx, localapi.ConnectPortRequest{MachineID: "m-shared", Port: 22}},
	} {
		ln, err := m.ConnectPortListener(c.ctx, c.req)
		if ln != nil {
			_ = ln.Close()
			t.Fatalf("%s: a listener was opened", name)
		}
		if problemCode(err) != "forbidden" {
			t.Fatalf("%s: err = %v, want forbidden", name, err)
		}
	}
}

// A machine outside the access view is opened only when the owner named it first (ConnectMachineAddress); an unnamed
// one is refused before any socket exists.
func TestOwnerPortListenerNeedsANamedMachineOutsideTheView(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, _ := newClient(t, Self{}, fn, nw, time.Now)
	ln, err := m.ConnectPortListener(ownerCtx, localapi.ConnectPortRequest{MachineID: "m-unknown", Port: 22})
	if ln != nil {
		_ = ln.Close()
		t.Fatal("a listener was opened for an unnamed machine")
	}
	if problemCode(err) != "machine_not_requested" {
		t.Fatalf("err = %v, want machine_not_requested", err)
	}
}

// The request is checked before anything is bound: a bad port or a missing machine never reaches the listener.
func TestOwnerPortListenerRejectsBadRequests(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, _ := newClient(t, Self{}, fn, nw, time.Now)
	for _, req := range []localapi.ConnectPortRequest{{MachineID: "", Port: 22}, {MachineID: "m1", Port: 0}, {MachineID: "m1", Port: 70000}} {
		if ln, err := m.ConnectPortListener(ownerCtx, req); ln != nil || problemCode(err) != "bad_request" {
			if ln != nil {
				_ = ln.Close()
			}
			t.Fatalf("%+v: err = %v, want bad_request", req, err)
		}
	}
}
