package sshd

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

// Errors of shared-server mode. Codes are stable and reach the CLI.
var (
	ErrSharedServerUnsupported = errors.New("shared_server_unsupported")
	ErrAccountExists           = errors.New("account_exists")
	ErrSystemAccount           = errors.New("system_account")
	ErrNotRecorded             = errors.New("account_not_recorded")
)

// posixName is the POSIX account and group name rule that hsulabd accepts (PROTOCOL section 2).
var posixName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// personName is what the account comment carries. It may not contain the passwd separator or line
// breaks, which would corrupt /etc/passwd.
var personName = regexp.MustCompile(`^[\p{L}\p{N}._ -]{1,64}$`)

// reservedNames are system account names that must never be created or removed here, even when
// they do not exist yet.
var reservedNames = map[string]bool{
	"root": true, "daemon": true, "bin": true, "sys": true, "sync": true, "games": true, "man": true,
	"lp": true, "mail": true, "news": true, "uucp": true, "proxy": true, "www-data": true, "backup": true,
	"list": true, "irc": true, "gnats": true, "nobody": true, "sshd": true, "hsulabd": true,
}

// CreatePlan is the fixed set of operations for one new account. The CLI shows Prompt to the person
// before they confirm, and Create runs exactly Commands.
type CreatePlan struct {
	Name      string
	Person    string
	ForUserID string
	Groups    []string
	Commands  [][]string
	Prompt    string
}

// PlanCreate validates a request and returns the fixed operations (useradd, then one usermod per
// group). Nothing runs here.
func PlanCreate(name, person string, groups []string) (CreatePlan, error) {
	if !validAccountName(name) {
		return CreatePlan{}, errors.New("account_name_invalid")
	}
	if !personName.MatchString(person) {
		return CreatePlan{}, errors.New("person_name_invalid")
	}
	for _, g := range groups {
		if !posixName.MatchString(g) || reservedNames[g] {
			return CreatePlan{}, errors.New("group_name_invalid")
		}
	}
	comment := "HsuLab " + person
	plan := CreatePlan{Name: name, Person: person, Groups: groups}
	plan.Commands = append(plan.Commands, []string{"useradd", "-m", "-s", "/bin/bash", "-c", comment, name})
	for _, g := range groups {
		plan.Commands = append(plan.Commands, []string{"usermod", "-aG", g, name})
	}
	plan.Prompt = promptText(plan)
	return plan, nil
}

// validAccountName applies the POSIX rule, refuses reserved names and names that start with an
// underscore (system accounts such as _apt).
func validAccountName(name string) bool {
	return posixName.MatchString(name) && !reservedNames[name] && !strings.HasPrefix(name, "_")
}

// promptText lists the exact operations and how to undo them. The person sees this before the
// account is created, in the terminal or on the confirmation page.
func promptText(p CreatePlan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Create the local account %q for %s on this machine.\n", p.Name, p.Person)
	b.WriteString("hsulabd will run exactly these commands:\n")
	for _, c := range p.Commands {
		b.WriteString("  " + strings.Join(quoteArgs(c), " ") + "\n")
	}
	b.WriteString("Every change is recorded in the hsulabd ledger. Undoing it deletes the account and its\n")
	b.WriteString("home directory, and only after a signed removal with a preview of the home size.\n")
	return b.String()
}

func quoteArgs(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsFunc(a, func(r rune) bool { return unicode.IsSpace(r) || r == '"' }) {
			out[i] = strconv.Quote(a)
		} else {
			out[i] = a
		}
	}
	return out
}

// Accounts runs shared-server operations through Runner and records them in the ledger.
type Accounts struct {
	Runner Runner
	Ledger *service.Ledger
	GOOS   string
}

// Create runs the plan. It refuses existing and system accounts, records the account as soon as
// useradd succeeds (so undo can always find it), then applies the groups.
func (a Accounts) Create(ctx context.Context, p CreatePlan) error {
	if a.GOOS != "linux" {
		return ErrSharedServerUnsupported
	}
	if !validAccountName(p.Name) {
		return errors.New("account_name_invalid")
	}
	uid, exists, err := a.lookup(ctx, p.Name)
	if err != nil {
		return err
	}
	if exists {
		if uid < 1000 {
			return ErrSystemAccount
		}
		return ErrAccountExists
	}
	if err := a.Runner.Run(ctx, p.Commands[0][0], p.Commands[0][1:]...); err != nil {
		return err
	}
	entry := service.LedgerEntry{Kind: service.KindAccount, Name: p.Name, ForUserID: p.ForUserID, CreatedAt: time.Now().UTC(), Groups: p.Groups}
	if err := a.Ledger.Add(entry); err != nil {
		return err
	}
	for _, c := range p.Commands[1:] {
		if err := a.Runner.Run(ctx, c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// lookup reads the passwd entry through getent. A missing account is not an error.
func (a Accounts) lookup(ctx context.Context, name string) (uid int, exists bool, err error) {
	out, err := a.Runner.Output(ctx, "getent", "passwd", name)
	if err != nil {
		return 0, false, nil //nolint:nilerr // getent exits non-zero for a missing account
	}
	fields := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(fields) < 3 {
		return 0, false, errors.New("passwd_entry_invalid")
	}
	n, err := strconv.Atoi(fields[2])
	if err != nil {
		return 0, false, errors.New("passwd_entry_invalid")
	}
	return n, true, nil
}

// Preview is what the owner sees before a signed removal: the account and its home directory size.
type Preview struct {
	Name      string
	Home      string
	HomeBytes int64
}

// Preview measures the home directory of a recorded account.
func (a Accounts) Preview(ctx context.Context, name string) (Preview, error) {
	if err := a.requireRecorded(name); err != nil {
		return Preview{}, err
	}
	home := "/home/" + name
	out, err := a.Runner.Output(ctx, "du", "-sb", home)
	if err != nil {
		return Preview{Name: name, Home: home}, nil //nolint:nilerr // no home directory to measure
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return Preview{Name: name, Home: home}, nil
	}
	size, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return Preview{}, errors.New("du_output_invalid")
	}
	return Preview{Name: name, Home: home, HomeBytes: size}, nil
}

// RemovalVerifier checks a signed hsulab.account-removal/1 document and returns the account it
// names. The verifier is the machine lock: only a document signed by a pinned signer passes.
type RemovalVerifier interface {
	VerifyRemoval(doc []byte) (string, error)
}

// Undo deletes one recorded account and its home directory, and only with a verified signed
// removal naming that account. Accounts that hsulabd did not create are never touched.
func (a Accounts) Undo(ctx context.Context, doc []byte, v RemovalVerifier) error {
	name, err := v.VerifyRemoval(doc)
	if err != nil {
		return err
	}
	return a.remove(ctx, name, true)
}

// remove deletes one account that the ledger records. home decides whether the home directory goes
// too (userdel -r). It never touches an account hsulabd did not create.
func (a Accounts) remove(ctx context.Context, name string, home bool) error {
	if !validAccountName(name) {
		return errors.New("account_name_invalid")
	}
	entry, err := a.recorded(name)
	if err != nil {
		return err
	}
	args := []string{name}
	if home {
		args = []string{"-r", name}
	}
	if err := a.Runner.Run(ctx, "userdel", args...); err != nil {
		return err
	}
	return a.Ledger.Drop(entry)
}

// RemoveSigned applies a verified hsulab.account-removal/1 document: every account must be recorded
// in the ledger, and each is removed with or without its home directory as the document says.
// Accounts are checked first, so a document naming an unknown account changes nothing.
func (a Accounts) RemoveSigned(ctx context.Context, accounts []policy.AccountRemoved) error {
	for _, acc := range accounts {
		if _, err := a.recorded(acc.Username); err != nil {
			return err
		}
	}
	for _, acc := range accounts {
		if err := a.remove(ctx, acc.Username, acc.RemoveHome); err != nil {
			return err
		}
	}
	return nil
}

func (a Accounts) requireRecorded(name string) error {
	_, err := a.recorded(name)
	return err
}

func (a Accounts) recorded(name string) (service.LedgerEntry, error) {
	entries, err := a.Ledger.Entries()
	if err != nil {
		return service.LedgerEntry{}, err
	}
	for _, e := range entries {
		if e.Kind == service.KindAccount && e.Name == name {
			return e, nil
		}
	}
	return service.LedgerEntry{}, ErrNotRecorded
}

// Record is one account the ledger holds, as reported to Connect (local_accounts). HomeBytes is nil
// when the home directory could not be measured in time.
type Record struct {
	Username  string
	ForUserID string
	CreatedAt time.Time
	Groups    []string
	HomeBytes *uint64
}

// homeMeasureTimeout bounds one `du` run in the report, so a huge home cannot stall the control loop.
const homeMeasureTimeout = 20 * time.Second

// Records lists the accounts the ledger records, with their home sizes.
func (a Accounts) Records(ctx context.Context) ([]Record, error) {
	entries, err := a.Ledger.Entries()
	if err != nil {
		return nil, err
	}
	var out []Record
	for _, e := range entries {
		if e.Kind != service.KindAccount {
			continue
		}
		rec := Record{Username: e.Name, ForUserID: e.ForUserID, CreatedAt: e.CreatedAt, Groups: append([]string{}, e.Groups...)}
		mctx, cancel := context.WithTimeout(ctx, homeMeasureTimeout)
		if p, err := a.Preview(mctx, e.Name); err == nil && p.HomeBytes >= 0 {
			size := uint64(p.HomeBytes)
			rec.HomeBytes = &size
		}
		cancel()
		out = append(out, rec)
	}
	return out, nil
}
