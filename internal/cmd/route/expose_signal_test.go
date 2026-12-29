//go:build !windows

package route

import (
	"net"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

// A real SIGINT (Ctrl-C) deletes the temporary route and ends the command successfully.
func TestExposeInterruptDeletesTheRoute(t *testing.T) {
	fastLease(t)
	listener, cidr := localListener(t)
	defer func() { _ = listener.Close() }()
	accept(listener)
	portal := &fakePortal{network: cidr, probeOK: true, taken: map[string]bool{}}
	env := cmdtest.New(t, portal, nil)
	run := start(env, "--via", "direct", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port), "--subdomain", "ctrlc")
	// Heartbeats run inside the signal handler's scope, so the signal cannot kill the test.
	eventually(t, "two heartbeats", func() bool { _, _, beats, _ := portal.state(); return beats >= 2 })
	if records, _ := loadRecords(); len(records) != 1 || records[0].Kind != kindTemporary {
		t.Fatalf("a running exposure is listed: %+v", records)
	}
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if err := run.wait(t); err != nil {
		t.Fatalf("Ctrl-C must end cleanly, got %v\n%s", err, run.stderr)
	}
	if _, _, _, deleted := portal.state(); !deleted {
		t.Fatal("Ctrl-C must delete the route")
	}
	if !strings.Contains(run.stderr.String(), "Deleted https://ctrlc.int.hsulab.net") {
		t.Fatalf("stderr:\n%s", run.stderr)
	}
	if records, _ := loadRecords(); len(records) != 0 {
		t.Fatalf("the record must be removed: %+v", records)
	}
}
