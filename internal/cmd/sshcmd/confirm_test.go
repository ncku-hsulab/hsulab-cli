package sshcmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// fakeAccounts is the shared-server part of Connect for one machine.
type fakeAccounts struct {
	ledger   []string
	created  []string
	pending  []bool
	statuses []string
	code     string
}

func (f *fakeAccounts) LedgerAccounts(context.Context, string) ([]string, error) {
	return f.ledger, nil
}

func (f *fakeAccounts) ConfirmAccount(_ context.Context, _, account string, pending bool) (string, error) {
	f.created = append(f.created, account)
	f.pending = append(f.pending, pending)
	return "conf-1", nil
}

func (f *fakeAccounts) ConfirmationStatus(context.Context, string, string) (string, string, error) {
	if len(f.statuses) == 0 {
		return "pending", "", nil
	}
	s := f.statuses[0]
	f.statuses = f.statuses[1:]
	return s, f.code, nil
}

// withoutTTY makes the login non-interactive (VS Code) for the duration of one test.
func withoutTTY(t *testing.T) {
	t.Helper()
	prev := openTTY
	openTTY = func() *os.File { return nil }
	t.Cleanup(func() { openTTY = prev })
}

// A VS Code login (no terminal) creates the confirmation, prints the configured Portal's page and
// returns once Connect reports the account created.
func TestAccountCreationWithoutTerminalPrintsURLAndWaits(t *testing.T) {
	withoutTTY(t)
	remote := &fakeAccounts{statuses: []string{"pending", "created"}}
	var stderr bytes.Buffer
	m := Machine{ID: "m1", Name: "gpu1", SharedServer: true, MappedAccounts: []string{"alice"}}
	if err := requestAccountCreation(context.Background(), &stderr, remote, "https://portal.example.edu/", m, "alice"); err != nil {
		t.Fatalf("err = %v", err)
	}
	want := "https://portal.example.edu/connect/m/gpu1/accounts/confirm/conf-1"
	if !strings.Contains(stderr.String(), want) || len(remote.created) != 1 || len(remote.pending) != 1 || !remote.pending[0] {
		t.Fatalf("stderr = %q created = %v pending = %v", stderr.String(), remote.created, remote.pending)
	}
}

// A refused confirmation surfaces Connect's code instead of a generic failure.
func TestAccountCreationRefusedSurfacesCode(t *testing.T) {
	withoutTTY(t)
	remote := &fakeAccounts{statuses: []string{"failed"}, code: "shared_server_disabled"}
	m := Machine{ID: "m1", Name: "gpu1", SharedServer: true, MappedAccounts: []string{"alice"}}
	err := requestAccountCreation(context.Background(), &bytes.Buffer{}, remote, "https://portal.example.edu", m, "alice")
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "shared_server_disabled" {
		t.Fatalf("err = %v", err)
	}
}

// The prompt only appears for a missing account that the owner mapped and shared-server mode allows.
func TestNeedsAccountOnlyForMappedMissingAccounts(t *testing.T) {
	remote := &fakeAccounts{ledger: []string{"bob"}}
	ctx := context.Background()
	on := Machine{ID: "m1", SharedServer: true, MappedAccounts: []string{"alice", "bob"}}
	if need, _ := needsAccount(ctx, remote, on, "alice"); !need {
		t.Fatal("mapped missing account not offered")
	}
	if need, _ := needsAccount(ctx, remote, on, "bob"); need {
		t.Fatal("existing account offered for creation")
	}
	if need, _ := needsAccount(ctx, remote, on, "carol"); need {
		t.Fatal("unmapped account offered")
	}
	off := on
	off.SharedServer = false
	if need, _ := needsAccount(ctx, remote, off, "alice"); need {
		t.Fatal("shared server off, yet offered")
	}
}

// On a terminal the person answers y/N; anything but yes declines and creates nothing.
func TestPromptAccountCreationAcceptsOnlyYes(t *testing.T) {
	yes, err := promptAccountCreation(&bytes.Buffer{}, "gpu1", "alice")
	if err != nil || yes {
		t.Fatalf("empty answer = %v %v", yes, err)
	}
	for in, want := range map[string]bool{"y\n": true, "YES\n": true, "n\n": false, "maybe\n": false} {
		tty := &ttyBuf{in: strings.NewReader(in)}
		got, err := promptAccountCreation(tty, "gpu1", "alice")
		if err != nil || got != want {
			t.Fatalf("answer %q = %v %v, want %v", in, got, err, want)
		}
		if !strings.Contains(tty.out.String(), "useradd") || !strings.Contains(tty.out.String(), "hsulab connect machine accounts remove gpu1 alice") {
			t.Fatalf("prompt does not explain the operations: %q", tty.out.String())
		}
	}
}

// ttyBuf is a stand-in terminal: prompts are written to out and answers come from in.
type ttyBuf struct {
	in  *strings.Reader
	out bytes.Buffer
}

func (t *ttyBuf) Read(p []byte) (int, error)  { return t.in.Read(p) }
func (t *ttyBuf) Write(p []byte) (int, error) { return t.out.Write(p) }
