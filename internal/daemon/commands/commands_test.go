package commands

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

func TestRemoveCleansLedgerKeepsAccounts(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(root, "hsulabd.service")
	bin := filepath.Join(root, "hsulab")
	for _, p := range []string{unit, bin, filepath.Join(state, "machine.key")} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ledger := service.NewLedger(filepath.Join(state, "ledger.json"))
	if err := ledger.Add(
		service.LedgerEntry{Kind: service.KindFile, Path: unit},
		service.LedgerEntry{Kind: service.KindFile, Path: bin},
		service.LedgerEntry{Kind: service.KindAccount, Name: "alice-lab"},
	); err != nil {
		t.Fatal(err)
	}
	uninstalls := 0
	r := Remover{Ledger: ledger, Uninstall: func(context.Context) error { uninstalls++; return nil }, StateDir: state}
	rep, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if uninstalls != 1 {
		t.Fatalf("service unloaded %d times", uninstalls)
	}
	for _, p := range []string{unit, bin, state} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s still exists", p)
		}
	}
	if len(rep.KeptAccounts) != 1 || rep.KeptAccounts[0] != "alice-lab" {
		t.Fatalf("kept accounts = %v; accounts must never be deleted by Remove", rep.KeptAccounts)
	}
}

func TestRemoveKeepsFailedEntries(t *testing.T) {
	state := t.TempDir()
	ledger := service.NewLedger(filepath.Join(state, "ledger.json"))
	if err := ledger.Add(service.LedgerEntry{Kind: service.KindService, Name: "hsulabd"}); err != nil {
		t.Fatal(err)
	}
	r := Remover{Ledger: ledger, Uninstall: func(context.Context) error { return errors.New("scm busy") }, StateDir: state}
	if _, err := r.Run(context.Background()); err == nil {
		t.Fatal("a failed service removal was reported as success")
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatal("state removed although removal failed")
	}
	if entries, err := ledger.Entries(); err != nil || len(entries) != 1 || entries[0].Kind != service.KindService {
		t.Fatal("lost the service record needed to retry removal")
	}
}

func TestDispatchRestartAndUnknownCommand(t *testing.T) {
	restarts := 0
	d := &Dispatcher{Restart: func() { restarts++ }}
	if res := d.Handle(context.Background(), Command{ID: "c1", Kind: KindRestart}); !res.OK || restarts != 1 {
		t.Fatalf("restart result %+v restarts=%d", res, restarts)
	}
	if res := d.Handle(context.Background(), Command{ID: "c2", Kind: "EXEC"}); res.OK || res.ErrorCode != "command_unknown" {
		t.Fatalf("unknown command result %+v", res)
	}
}

// Commands past maxConcurrentCommands are refused with command_busy instead of piling up.
func TestCommandsOverTheLimitAreBusy(t *testing.T) {
	release := make(chan struct{})
	d := &Dispatcher{Restart: func() { <-release }}
	results := make(chan Result, maxConcurrentCommands)
	for i := range maxConcurrentCommands {
		go func() {
			results <- d.Handle(context.Background(), Command{ID: string(rune('a' + i)), Kind: KindRestart})
		}()
	}
	for d.running.Load() < maxConcurrentCommands {
		runtime.Gosched()
	}
	if res := d.Handle(context.Background(), Command{ID: "x", Kind: KindRestart}); res.ErrorCode != "command_busy" {
		t.Fatalf("command over the limit = %+v", res)
	}
	close(release)
	for range maxConcurrentCommands {
		if res := <-results; !res.OK {
			t.Fatalf("command inside the limit = %+v", res)
		}
	}
}
