package sshcmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// Confirmation timing (PROTOCOL 12.1a): the daemon creates an account only inside a 2 min window.
const (
	accountConfirmWait = 2 * time.Minute
	accountConfirmPoll = 2 * time.Second
)

// AccountConfirmURL is the dashboard page on which the person approves one account creation. The origin
// is the configured Portal (config), never a constant.
func AccountConfirmURL(origin, machine, confirmationID string) string {
	return strings.TrimSuffix(origin, "/") + "/connect/m/" + url.PathEscape(machine) + "/accounts/confirm/" + url.PathEscape(confirmationID)
}

// openTTY opens the terminal a login prompts on. Tests replace it so they never read /dev/tty.
var openTTY = func() *os.File { return openTerminalIf(true) }

// openTerminalIf returns the controlling terminal (/dev/tty) when the login is interactive and a
// terminal exists; it is nil for VS Code and scripts, which have none.
func openTerminalIf(interactive bool) *os.File {
	if !interactive {
		return nil
	}
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil
	}
	return f
}

// promptAccountCreation asks on the terminal before the target creates a missing account the person
// is mapped to. It explains the fixed operations and how to undo them, and accepts only y or yes.
func promptAccountCreation(tty io.ReadWriter, machine, account string) (bool, error) {
	_, err := fmt.Fprintf(tty,
		"hsulab: the account %q does not exist on %s, and your access maps to it.\n"+
			"Creating it runs fixed operations on that machine: useradd (creating the account and its home\n"+
			"directory) and the group changes the account map lists. Undo later with:\n"+
			"  hsulab machine accounts remove %s %s\n"+
			"Create the account? [y/N] ", account, machine, machine, account)
	if err != nil {
		return false, err
	}
	answer, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(answer), "y") || strings.EqualFold(strings.TrimSpace(answer), "yes"), nil
}

// needsAccount reports whether a login to account on m should first ask for its creation: the
// shared-server mode is on, the account map gives the caller that account, and the ledger lacks it.
func needsAccount(ctx context.Context, remote AccountRemote, m Machine, account string) (bool, error) {
	if !m.SharedServer || !contains(m.MappedAccounts, account) {
		return false, nil
	}
	ledger, err := remote.LedgerAccounts(ctx, m.ID)
	if err != nil {
		// The ledger is for the owner and administrators (GET /machines/{id}/accounts). A person who is
		// only mapped to the account cannot read it, so the account may be missing: ask. Creating an account
		// that exists is idempotent on the machine (already_exists).
		if isRefusal(err) {
			return true, nil
		}
		return false, err
	}
	return !contains(ledger, account), nil
}

// requestAccountCreation handles a Portal-certificate login to a missing account the person is
// mapped to. With a terminal it asks y/N and that answer is the approval: the confirmation is relayed at
// once. Without one (VS Code) it creates a pending confirmation, prints the dashboard URL where the same
// person approves it, and waits for the outcome.
func requestAccountCreation(ctx context.Context, stderr io.Writer, remote AccountRemote, origin string, m Machine, account string) error {
	tty := openTTY()
	if tty != nil {
		defer func() { _ = tty.Close() }()
		ok, err := promptAccountCreation(tty, m.Name, account)
		if err != nil {
			return err
		}
		if !ok {
			return &clierr.Error{Exit: clierr.ExitForbidden, Code: "account_creation_declined", Message: fmt.Sprintf("account %q was not created on %s", account, m.Name)}
		}
	}
	pending := tty == nil
	id, err := remote.ConfirmAccount(ctx, m.ID, account, pending)
	if err != nil {
		return err
	}
	if pending && stderr != nil {
		_, _ = fmt.Fprintf(stderr, "hsulab: approve creating account %q on %s here: %s\n",
			account, m.Name, AccountConfirmURL(origin, m.Name, id))
	}
	return waitAccountCreation(ctx, remote, m, id, account)
}

// waitAccountCreation polls the confirmation for up to accountConfirmWait.
func waitAccountCreation(ctx context.Context, remote AccountRemote, m Machine, id, account string) error {
	deadline := time.Now().Add(accountConfirmWait)
	for {
		status, code, err := remote.ConfirmationStatus(ctx, m.ID, id)
		if err != nil {
			return err
		}
		switch strings.ToLower(status) {
		case "created", "completed", "succeeded":
			return nil
		case "failed", "refused", "expired", "declined":
			if code == "" {
				code = "account_creation_" + strings.ToLower(status)
			}
			return &clierr.Error{Exit: clierr.ExitForbidden, Code: code, Message: fmt.Sprintf("account %q on %s was not created", account, m.Name)}
		}
		if time.Now().After(deadline) {
			return &clierr.Error{Exit: clierr.ExitError, Code: "account_creation_timeout", Message: fmt.Sprintf("account %q on %s is still being created; try the login again", account, m.Name)}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(accountConfirmPoll):
		}
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
