package forward

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

var (
	ownerCtx    = localapi.WithPeer(context.Background(), localapi.Peer{UID: 501, Owner: true})
	otherCtx    = localapi.WithPeer(context.Background(), localapi.Peer{UID: 502})
	rootCtx     = localapi.WithPeer(context.Background(), localapi.Peer{UID: 0, Administrator: true})
	problemCode = func(err error) string {
		var p *localapi.Problem
		if errors.As(err, &p) {
			return p.Code
		}
		return ""
	}
)

// The owner may name a machine outside the access view; it gets an address, an alias and a hosts name.
func TestOwnerNamesMachineOutsideView(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	got, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m1", Machine: "gpu1"})
	if err != nil {
		t.Fatalf("owner request: %v", err)
	}
	if got.Address != "127.77.0.2" || got.Host != "gpu1.hsulab.internal" || got.Machine != "gpu1" {
		t.Fatalf("answer = %+v", got)
	}
	if !fn.hasAlias("127.77.0.2") || !strings.Contains(hostsText(t, hosts), "127.77.0.2 gpu1.hsulab.internal") {
		t.Fatal("alias or hosts name missing for the requested machine")
	}
}

// A caller who is not the owner, root included, gets forbidden for a machine outside the view, and nothing is named.
func TestNonOwnerOutsideViewIsForbidden(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	for _, ctx := range []context.Context{otherCtx, rootCtx, context.Background()} {
		_, err := m.ConnectMachineAddress(ctx, localapi.ConnectMachineRef{MachineID: "m1", Machine: "gpu1"})
		if problemCode(err) != "forbidden" {
			t.Fatalf("non-owner got %v, want forbidden", err)
		}
	}
	if strings.Contains(hostsText(t, hosts), "gpu1") || fn.hasAlias("127.77.0.2") {
		t.Fatal("a refused request changed the hosts file or the aliases")
	}
}

// The daemon's own machine is named like any other: the owner asks for its address with its own machine ID.
func TestSelfMachineAddress(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, _ := newClient(t, Self{}, fn, nw, time.Now)
	got, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "self-machine", Machine: "this-mac"})
	if err != nil || got.Host != "this-mac.hsulab.internal" {
		t.Fatalf("self machine = %+v, %v", got, err)
	}
}

// A name already used by a different machine is refused, whether the view or an earlier request holds it.
func TestNameCollisionRefused(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, _ := newClient(t, Self{}, fn, nw, time.Now)
	ctx := context.Background()
	if err := m.SetAccess(ctx, []Machine{{ID: "m2", Name: "gpu1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m1", Machine: "gpu1"}); problemCode(err) != "machine_name_taken" {
		t.Fatalf("name held by a view machine: %v", err)
	}
	if _, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m3", Machine: "lab"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m4", Machine: "lab"}); problemCode(err) != "machine_name_taken" {
		t.Fatalf("name held by a requested machine: %v", err)
	}
	// The same machine may rename itself to a name nobody holds.
	if _, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m3", Machine: "lab2"}); err != nil {
		t.Fatalf("rename of a requested machine: %v", err)
	}
	if _, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m5", Machine: "bad name"}); problemCode(err) != "bad_name" {
		t.Fatalf("invalid name: %v", err)
	}
}

// Requested machines survive a restart: the hosts name and the address come back from the state file.
func TestRequestedPersistsAcrossReload(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	ctx := context.Background()
	first, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m1", Machine: "gpu1"})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(hosts)
	reopened, err := NewManager(Config{
		GOOS: "linux", StateDir: filepath.Join(dir, "state"), HostsPath: hosts,
		Self: Self{}, Net: fn, Now: time.Now, Log: m.cfg.Log,
		Listen: nw.listen, Policy: clientStore(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hostsText(t, hosts), first.Address+" gpu1.hsulab.internal") || !fn.hasAlias(first.Address) {
		t.Fatalf("requested machine lost after reload:\n%s", hostsText(t, hosts))
	}
	again, err := reopened.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m1", Machine: "gpu1"})
	if err != nil || again.Address != first.Address {
		t.Fatalf("address changed after reload: %+v, %v", again, err)
	}
}

// Releasing the last port of a machine drops its hosts name; its address stays allocated to it.
func TestReleaseRemovesHostsName(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	ctx := context.Background()
	first, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m1", Machine: "gpu1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.ConnectReleaseAddress(otherCtx, localapi.ConnectMachineRef{MachineID: "m1"}); problemCode(err) != "forbidden" {
		t.Fatalf("non-owner release: %v", err)
	}
	if err := m.ConnectReleaseAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m1"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(hostsText(t, hosts), "gpu1") {
		t.Fatalf("released machine still named:\n%s", hostsText(t, hosts))
	}
	again, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m1", Machine: "gpu1"})
	if err != nil || again.Address != first.Address {
		t.Fatalf("address not stable across release: %+v, %v (first %s)", again, err, first.Address)
	}
	_ = ctx
}

// When the access view lists a requested machine, the view's name wins and the request is dropped.
func TestViewNameWinsOverRequested(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	ctx := context.Background()
	if _, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m1", Machine: "old-name"}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetAccess(ctx, []Machine{{ID: "m1", Name: "gpu1"}}); err != nil {
		t.Fatal(err)
	}
	text := hostsText(t, hosts)
	if strings.Contains(text, "old-name") || !strings.Contains(text, "127.77.0.2 gpu1.hsulab.internal") {
		t.Fatalf("view name did not win:\n%s", text)
	}
	if got := m.state.Snapshot().Requested; len(got) != 0 {
		t.Fatalf("request still stored after the view listed the machine: %v", got)
	}
}

// A view machine that takes a requested name supersedes the request, so the hosts file has one owner for the name.
func TestViewNameSupersedesRequestedName(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	ctx := context.Background()
	if _, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m1", Machine: "gpu1"}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetAccess(ctx, []Machine{{ID: "m2", Name: "gpu1"}}); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(hostsText(t, hosts), "gpu1.hsulab.internal"); n != 1 {
		t.Fatalf("name used %d times:\n%s", n, hostsText(t, hosts))
	}
}

// The state file is written only when a request changes something, not on every access view.
func TestSetAccessWritesStateOnlyWhenPruning(t *testing.T) {
	fn, nw := newFakeNet(), newFakeNetwork()
	m, hosts := newClient(t, Self{}, fn, nw, time.Now)
	ctx := context.Background()
	if _, err := m.ConnectMachineAddress(ownerCtx, localapi.ConnectMachineRef{MachineID: "m1", Machine: "gpu1"}); err != nil {
		t.Fatal(err)
	}
	view := []Machine{{ID: "m2", Name: "other"}}
	// The first view allocates m2's address, which is saved; the repeat has nothing new to save.
	if err := m.SetAccess(ctx, view); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(hosts), "state", "forwards.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := m.SetAccess(ctx, view); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("an unchanged access view wrote the state file")
	}
}
