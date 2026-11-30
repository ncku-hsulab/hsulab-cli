package sshd

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

type fakeVerifier struct {
	name string
	err  error
}

func (f fakeVerifier) VerifyRemoval(doc []byte) (string, error) { return f.name, f.err }

func newAccounts(t *testing.T, r Runner, goos string) (Accounts, *service.Ledger) {
	t.Helper()
	ledger := service.NewLedger(filepath.Join(t.TempDir(), "ledger.json"))
	return Accounts{Runner: r, Ledger: ledger, GOOS: goos}, ledger
}

func TestPlanCreateGoldenAndValidation(t *testing.T) {
	plan, err := PlanCreate("alice", "Alice Chen", []string{"docker"})
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, filepath.Join("testdata", "account-plan.golden"), []byte(plan.Prompt))
	want := []string{"useradd", "-m", "-s", "/bin/bash", "-c", "HsuLab Alice Chen", "alice"}
	if strings.Join(plan.Commands[0], "|") != strings.Join(want, "|") {
		t.Fatalf("useradd args = %q", plan.Commands[0])
	}

	bad := []struct {
		name, person string
		groups       []string
	}{
		{"Root", "x", nil},        // upper case
		{"1abc", "x", nil},        // digit first
		{"_apt", "x", nil},        // underscore prefix (system style)
		{"root", "x", nil},        // reserved
		{"nobody", "x", nil},      // reserved
		{"alice", "a:b", nil},     // passwd separator in the comment
		{"alice", "x\nroot", nil}, // line break
		{"alice", "x", []string{"sudo x"}},
		{"alice", "x", []string{"root"}},
	}
	for _, c := range bad {
		if _, err := PlanCreate(c.name, c.person, c.groups); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}

func TestCreateRecordsAndRunsOnlyThePlan(t *testing.T) {
	r := newFakeRunner()
	r.fail["getent passwd alice"] = errors.New("exit 2") // no such account
	acc, ledger := newAccounts(t, r, "linux")
	plan, _ := PlanCreate("alice", "Alice Chen", []string{"docker"})
	if err := acc.Create(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	if !r.called("useradd -m -s /bin/bash -c HsuLab Alice Chen alice") {
		t.Fatalf("useradd not run as planned: %v", r.calls)
	}
	entries, _ := ledger.Entries()
	if len(entries) != 1 || entries[0].Name != "alice" {
		t.Fatalf("ledger = %+v", entries)
	}
	if !r.called("usermod -aG docker alice") {
		t.Fatalf("group not applied: %v", r.calls)
	}
}

func TestCreateRefusesExistingAndSystemAccountsAndOtherPlatforms(t *testing.T) {
	plan, _ := PlanCreate("alice", "Alice", nil)

	existing := newFakeRunner()
	existing.output["getent passwd alice"] = "alice:x:1000:1000::/home/alice:/bin/bash\n"
	acc, _ := newAccounts(t, existing, "linux")
	if err := acc.Create(context.Background(), plan); !errors.Is(err, ErrAccountExists) {
		t.Fatalf("existing: %v", err)
	}

	system := newFakeRunner()
	system.output["getent passwd alice"] = "alice:x:0:0::/root:/bin/bash\n"
	acc, _ = newAccounts(t, system, "linux")
	if err := acc.Create(context.Background(), plan); !errors.Is(err, ErrSystemAccount) {
		t.Fatalf("system: %v", err)
	}
	if len(system.calls) != 1 {
		t.Fatalf("calls after refusal: %v", system.calls)
	}

	acc, _ = newAccounts(t, newFakeRunner(), "darwin")
	if err := acc.Create(context.Background(), plan); !errors.Is(err, ErrSharedServerUnsupported) {
		t.Fatalf("darwin: %v", err)
	}
}

func TestUndoNeedsVerifiedRemovalAndRecordedAccount(t *testing.T) {
	r := newFakeRunner()
	r.output["du -sb /home/alice"] = "123456\t/home/alice\n"
	acc, ledger := newAccounts(t, r, "linux")
	if err := ledger.Add(service.LedgerEntry{Kind: service.KindAccount, Name: "alice"}); err != nil {
		t.Fatal(err)
	}

	pv, err := acc.Preview(context.Background(), "alice")
	if err != nil || pv.HomeBytes != 123456 || pv.Home != "/home/alice" {
		t.Fatalf("preview = %+v, %v", pv, err)
	}

	// Without a verified removal nothing is deleted.
	if err := acc.Undo(context.Background(), []byte("doc"), fakeVerifier{err: errors.New("signature_invalid")}); err == nil {
		t.Fatal("undo without a verified removal")
	}
	if r.called("userdel -r alice") {
		t.Fatal("account deleted without a signed removal")
	}

	// An account hsulabd did not create is never removed, even with a valid removal.
	if err := acc.Undo(context.Background(), []byte("doc"), fakeVerifier{name: "bob"}); !errors.Is(err, ErrNotRecorded) {
		t.Fatalf("unrecorded account: %v", err)
	}

	if err := acc.Undo(context.Background(), []byte("doc"), fakeVerifier{name: "alice"}); err != nil {
		t.Fatal(err)
	}
	if !r.called("userdel -r alice") {
		t.Fatalf("userdel not run: %v", r.calls)
	}
	if entries, _ := ledger.Entries(); len(entries) != 0 {
		t.Fatalf("ledger after undo = %+v", entries)
	}
}
