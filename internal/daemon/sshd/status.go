package sshd

import (
	"context"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sysaccount"
)

// maxStatusAccounts bounds the account list of one SshdStatus (the relay and connect-api cut at the same size).
const maxStatusAccounts = 256

// StatusSource is what the sshd status reads. Usernames may be nil (no directory yet).
type StatusSource struct {
	Paths  Paths
	Policy Policy
	// Usernames returns a member's Portal username for the same-name default (directory.Cache.Username).
	Usernames func(userID string) (string, bool)
	// Lookup checks one account name. Nil means sysaccount.Lookup.
	Lookup func(name string) sysaccount.Presence
	// Dial checks the sshd port. Nil dials 127.0.0.1:22 with a one second timeout.
	Dial func() bool
	// LoginAccounts lists the machine's ordinary login accounts. Nil reads Paths.Root with sysaccount.LoginAccounts.
	LoginAccounts func() ([]string, error)
	// RootLogin reads whether sshd lets root log in. Nil runs sshd -T with ExecRunner (ReadRootLogin).
	RootLogin func() controlv1.SshdStatus_RootLogin
}

// rootLoginTimeout bounds the sshd -T run of one status report.
const rootLoginTimeout = 5 * time.Second

// ReadRootLogin asks sshd for its effective permitrootlogin for a root login from this machine (PROTOCOL.md 12.28):
// yes, prohibit-password and without-password let a certificate log in as root; no and forced-commands-only do
// not. A failed run or a missing line is UNSPECIFIED, so Portal does not offer root. hsulabd never changes it.
func ReadRootLogin(ctx context.Context, r Runner) controlv1.SshdStatus_RootLogin {
	ctx, cancel := context.WithTimeout(ctx, rootLoginTimeout)
	defer cancel()
	out, err := r.Output(ctx, sshdBinary, "-T", "-C", "user=root,host=localhost,addr=127.0.0.1")
	if err != nil {
		return controlv1.SshdStatus_ROOT_LOGIN_UNSPECIFIED
	}
	return parseRootLogin(string(out))
}

// parseRootLogin reads the permitrootlogin line of sshd -T output.
func parseRootLogin(out string) controlv1.SshdStatus_RootLogin {
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || !strings.EqualFold(key, "permitrootlogin") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "yes", "prohibit-password", "without-password":
			return controlv1.SshdStatus_ROOT_LOGIN_ALLOWED
		case "no", "forced-commands-only":
			return controlv1.SshdStatus_ROOT_LOGIN_REFUSED
		}
		return controlv1.SshdStatus_ROOT_LOGIN_UNSPECIFIED
	}
	return controlv1.SshdStatus_ROOT_LOGIN_UNSPECIFIED
}

// Status reports whether sshd listens, whether host keys exist, and the presence of every account name the
// policy or the same-name default would map (PROTOCOL.md 12.5). Only those names are looked up, never the full
// passwd.
func (s StatusSource) Status() *controlv1.SshdStatus {
	dial := s.Dial
	if dial == nil {
		dial = func() bool {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(22)))
			if err != nil {
				return false
			}
			_ = c.Close()
			return true
		}
	}
	lookup := s.Lookup
	if lookup == nil {
		lookup = sysaccount.Lookup
	}
	keys, _ := filepath.Glob(s.Paths.HostKeyGlob())
	st := &controlv1.SshdStatus{Listening: dial(), HostKeys: len(keys) > 0}
	for _, name := range s.names() {
		if len(st.Accounts) == maxStatusAccounts {
			break
		}
		p := lookup(name)
		st.Accounts = append(st.Accounts, &controlv1.SshAccountPresence{Username: name, Exists: p.Exists, System: p.System})
	}
	// The login-account list is a convenience for Portal's choice; an unreadable database reports none (not
	// reported), so Portal keeps its earlier behavior.
	logins := s.LoginAccounts
	if logins == nil {
		logins = func() ([]string, error) { return sysaccount.LoginAccounts(s.Paths.Root) }
	}
	if names, err := logins(); err == nil {
		st.LoginAccounts = names
		st.LoginAccountsReported = true
	}
	rootLogin := s.RootLogin
	if rootLogin == nil {
		rootLogin = func() controlv1.SshdStatus_RootLogin { return ReadRootLogin(context.Background(), ExecRunner{}) }
	}
	if st.Listening {
		st.RootLogin = rootLogin()
	}
	return st
}

// names lists the account names to check: every account the policy names (account map, grants, admins) and the
// same-name default of each owner chain and user grantee the account map names nowhere. A default that is a
// system account is listed too, so Portal can say why it does not map.
func (s StatusSource) names() []string {
	doc, err := s.Policy.Policy()
	if err != nil {
		return nil
	}
	var out []string
	add := func(names ...string) {
		for _, n := range names {
			if n != "" && !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	}
	for _, m := range doc.SSH.AccountMap {
		add(m.Accounts...)
	}
	for _, g := range doc.Grants {
		add(g.SSHAccounts...)
	}
	add(doc.AdminsAllowed.SSHAccounts...)
	if s.Usernames == nil {
		return out
	}
	people := make([]string, 0, len(doc.Signers)+len(doc.Grants))
	for _, sg := range doc.Signers {
		people = append(people, sg.UserID)
	}
	for _, g := range doc.Grants {
		if g.Grantee.Type == "user" && slices.Contains(g.Permissions, "SSH") {
			people = append(people, g.Grantee.ID)
		}
	}
	for _, id := range people {
		if mapped(doc, id) {
			continue
		}
		if username, ok := s.Usernames(id); ok {
			if account, ok := policy.DefaultSSHAccount(username); ok {
				add(account)
			}
		}
	}
	return out
}

func mapped(doc policy.MachinePolicy, userID string) bool {
	for _, m := range doc.SSH.AccountMap {
		if m.Grantee.Type == "user" && m.Grantee.ID == userID {
			return true
		}
	}
	return false
}
