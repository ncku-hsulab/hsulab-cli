package sshcmd

import (
	"context"
	"errors"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// Check states. A failed check stops a login; a warning is shown but the login goes on.
const (
	StateOK    = "ok"
	StateFixed = "fixed"
	StateWarn  = "warn"
	StateFail  = "fail"
)

// Check is one preflight result: what was checked, how it went, and one line that says what is wrong
// and what to do, and where. Code is the stable reason, for --output json and HSULAB_DEBUG.
type Check struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Message string `json:"message,omitempty"`
	Code    string `json:"code,omitempty"`
}

// MachineReport is the preflight of one machine.
type MachineReport struct {
	Machine string `json:"machine"`
	Host    string `json:"host"`
	// Ready is true when nothing failed: `ssh <host>` should log in.
	Ready bool `json:"ready"`
	// Login is the account ssh asks for; Accounts are the accounts the Portal certificate allows.
	Login    string   `json:"login,omitempty"`
	Command  string   `json:"command,omitempty"`
	Accounts []string `json:"accounts,omitempty"`
	// Route is how the connection goes: local (this machine's own sshd), hsulabd, or direct.
	Route  string  `json:"route,omitempty"`
	Checks []Check `json:"checks"`
}

// Route names.
const (
	RouteLocal  = "local"
	RouteDaemon = "hsulabd"
	RouteDirect = "direct"
)

// Local is what the preflight knows about this computer. Tests fill it with fixed answers.
type Local struct {
	// MachineID is the machine the local hsulabd runs as ("" when no daemon answers), and DaemonUp
	// whether one answers at all.
	MachineID string
	DaemonUp  bool
	MeshIssue string
	// GOOS is this computer's operating system.
	GOOS string
	// SSHD reports whether this computer's sshd accepts connections on port 22.
	SSHD func(ctx context.Context) error
	// AccountExists reports whether a local account exists here.
	AccountExists func(name string) bool
}

// Preflight checks one machine. With fix set it also writes what it can: the verified host keys and
// the certificate. login is the account ssh will ask for.
type Preflight struct {
	Remote       Remote
	Keys         Keys
	KnownHosts   string
	PortalOrigin string
	Local        Local
	Now          func() time.Time
	Fix          bool
}

// machinePage is the Portal page of a machine (page "" is its overview).
func machinePage(origin, machine, page string) string {
	u := strings.TrimSuffix(origin, "/") + "/connect/m/" + url.PathEscape(machine)
	if page != "" {
		u += "/" + page
	}
	return u
}

// Run checks the machine behind host for a login as login.
func (p Preflight) Run(ctx context.Context, host, login string) (rep MachineReport, m Machine) {
	name, _ := MachineName(host)
	rep = MachineReport{Machine: name, Host: host, Login: login}
	add := func(c Check) { rep.Checks = append(rep.Checks, c) }
	defer func() { rep.Ready = !rep.failed() }()
	if code := p.Local.MeshIssue; code != "" {
		add(Check{Name: "local_daemon", State: StateFail, Code: code, Message: msg.T(code)})
		return rep, Machine{}
	}

	m, err := p.Remote.Resolve(ctx, name)
	if err != nil {
		m = Machine{}
		add(resolveFailure(name, err))
		return rep, Machine{}
	}
	// Every login names its account (PROTOCOL.md 12.28). Without one from ssh, the person's default login is checked.
	if accounts := m.LoginAccounts(); login == "" && len(accounts) > 0 {
		login = accounts[0]
		rep.Login = login
	}
	// A Portal certificate works only through a tunnel of the device it is bound to, and hsulabd's machine key gets
	// no grants: with a device key this computer opens its own tunnel. hsulabd carries the logins of a computer that
	// has none (the person's own keys, on machines they own or administer).
	self := p.Local.MachineID != "" && p.Local.MachineID == m.ID
	switch {
	case self:
		rep.Route = RouteLocal
	case p.Keys.Device == "" && p.Local.DaemonUp:
		rep.Route = RouteDaemon
	default:
		rep.Route = RouteDirect
	}
	if c, ok := p.access(m, self); !ok {
		add(c)
		return rep, m
	}
	add(Check{Name: "access", State: StateOK})
	switch {
	case self:
		add(p.hostKeys(ctx, host, m, self))
		add(p.localSSHD(ctx))
	case m.Sshd != nil && !m.Sshd.Listening:
		// The machine said its sshd is off: that is the whole story, before any host key or certificate.
		add(Check{Name: "sshd", State: StateFail, Code: "sshd_not_running", Message: sshdStoppedMessage(strings.ToLower(m.OS), m.Name)})
	default:
		add(p.hostKeys(ctx, host, m, self))
	}
	cert := p.certificate(ctx, host, login, m)
	add(cert.check)
	rep.Accounts = cert.accounts
	if len(rep.Accounts) == 0 {
		rep.Accounts = m.LoginAccounts()
	}
	rep.Command = suggestSSH(host, login, rep.Accounts, m.Sshd)
	if c, ok := p.account(host, m, self, login, cert); ok {
		add(c)
	}
	return rep, m
}

// failed reports whether any check failed.
func (r MachineReport) failed() bool {
	return slices.ContainsFunc(r.Checks, func(c Check) bool { return c.State == StateFail })
}

// FirstFailure is the first failed check, if any.
func (r MachineReport) FirstFailure() (Check, bool) {
	for _, c := range r.Checks {
		if c.State == StateFail {
			return c, true
		}
	}
	return Check{}, false
}

// resolveFailure explains why the machine could not be read from Connect.
func resolveFailure(name string, err error) Check {
	c := Check{Name: "machine", State: StateFail}
	switch code := refusalCode(err); {
	case signedOut(err):
		c.Code, c.Message = "not_logged_in", msg.T("pf_signed_out")
	case code == "not_found" || code == "http_404" || code == "machine_not_found":
		c.Code, c.Message = code, msg.T("pf_no_machine", name)
	case code != "":
		c.Code, c.Message = code, msg.T("pf_no_machine", name)
	case isRateLimited(err):
		c.State, c.Code, c.Message = StateWarn, "rate_limited", msg.T("pf_rate_limited")
	default:
		debugf("hsulab connect ssh: machine %s: %v", name, err)
		c.State, c.Code, c.Message = StateWarn, "connect_unreachable", msg.T("pf_connect_unreachable")
	}
	return c
}

// signedOut reports whether err means there is no usable sign-in.
func signedOut(err error) bool {
	if refusalCode(err) == codeSignedOut {
		return true
	}
	var ce *clierr.Error
	return errors.As(err, &ce) && ce.Code == clierr.ErrNotLoggedIn.Code
}

// access checks the machine's state and the person's SSH access, in the order a person would fix them.
func (p Preflight) access(m Machine, self bool) (Check, bool) {
	fail := func(code, message string) (Check, bool) {
		return Check{Name: "access", State: StateFail, Code: code, Message: message}, false
	}
	switch {
	case m.Disabled:
		return fail("machine_disabled", msg.T("pf_disabled", m.Name))
	case !m.CanSSH:
		return fail("ssh_not_granted", msg.T("pf_no_ssh_access", m.Name, machinePage(p.PortalOrigin, m.Name, "")))
	case m.SSHOff() && m.Mine:
		return fail("ssh_disabled", msg.T("pf_ssh_off_owner", m.Name, machinePage(p.PortalOrigin, m.Name, "ssh")))
	case m.SSHOff():
		return fail("ssh_disabled", msg.T("pf_ssh_off", m.Name))
	case !m.Online && !self:
		// The machine's own sshd answers without the relay, so this computer being offline is no failure.
		return fail("machine_offline", msg.T("pf_offline", m.Name))
	}
	return Check{}, true
}

// hostKeys fetches and verifies the signed host keys and, with Fix, pins them in the managed known_hosts.
// When Connect has none, it explains the likely cause: sshd is not running on the machine.
func (p Preflight) hostKeys(ctx context.Context, host string, m Machine, self bool) Check {
	c := Check{Name: "host_keys"}
	doc, err := p.Remote.HostKeys(ctx, m.ID)
	if err == nil {
		keys, verr := VerifyHostKeys(doc, m.ID, m.MachineKey, m.GenesisKeyID)
		if verr != nil {
			// A document that does not verify is never trusted; this is not something the person can fix.
			c.State, c.Code, c.Message = StateFail, "host_keys_unverified", msg.T("pf_host_keys_bad", m.Name)
			return c
		}
		c.State = StateOK
		if p.Fix && p.KnownHosts != "" {
			existing, rerr := os.ReadFile(p.KnownHosts)
			if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return Check{Name: "host_keys", State: StateFail, Code: "known_hosts_unreadable", Message: rerr.Error()}
			}
			next := RenderKnownHosts(existing, host, keys)
			if string(next) != string(existing) {
				if werr := WriteFileAtomic(p.KnownHosts, next, 0o600); werr != nil {
					return Check{Name: "host_keys", State: StateFail, Code: "known_hosts_unwritable", Message: werr.Error()}
				}
				c.State = StateFixed
			}
		}
		return c
	}
	c.State = StateFail
	if pinned(p.KnownHosts, host) {
		// Keys pinned earlier still let ssh check the host; the refresh is retried next time.
		c.State = StateWarn
	}
	code := refusalCode(err)
	switch {
	case code == "host_keys_not_reported" || code == "not_found" || code == "http_404":
		c.Code = "host_keys_not_reported"
		if self && p.Local.SSHD != nil && p.Local.SSHD(ctx) != nil {
			c.Code = "sshd_not_running"
		}
		c.Message = p.noHostKeys(ctx, m, self)
	case isHostKeysUnsigned(err):
		c.Code, c.Message = "host_keys_unsigned", msg.T("pf_host_keys_bad", m.Name)
	case isRateLimited(err):
		c.Code, c.Message = "rate_limited", msg.T("pf_rate_limited")
	default:
		debugf("hsulab connect ssh: host keys of %s: %v", m.Name, err)
		c.Code, c.Message = "connect_unreachable", msg.T("pf_connect_unreachable")
		if code != "" {
			c.Code = code
		}
	}
	return c
}

// noHostKeys explains a machine without published host keys.
func (p Preflight) noHostKeys(ctx context.Context, m Machine, self bool) string {
	if self && p.Local.SSHD != nil {
		if err := p.Local.SSHD(ctx); err != nil {
			return sshdOffMessage(p.Local.GOOS, "")
		}
		return msg.T("pf_host_keys_pending_self", restartDaemonCommand(p.Local.GOOS))
	}
	return sshdOffMessage(strings.ToLower(m.OS), m.Name)
}

// sshdStoppedMessage says that the machine reported its sshd off, and how to turn it on there.
func sshdStoppedMessage(goos, machine string) string {
	switch goos {
	case "darwin":
		return msg.T("pf_remote_login_stopped", machine)
	case "windows":
		return msg.T("pf_sshd_stopped_windows", machine)
	}
	return msg.T("pf_sshd_stopped", machine)
}

// sshdOffMessage says how to turn sshd on: on this computer when machine is "", otherwise on machine.
func sshdOffMessage(goos, machine string) string {
	switch {
	case goos == "darwin" && machine == "":
		return msg.T("pf_remote_login_off_here")
	case goos == "darwin":
		return msg.T("pf_remote_login_off", machine)
	case goos == "windows" && machine == "":
		return msg.T("pf_sshd_off_windows_here")
	case goos == "windows":
		return msg.T("pf_sshd_off_windows", machine)
	case machine == "":
		return msg.T("pf_sshd_off_here")
	}
	return msg.T("pf_sshd_off", machine)
}

// restartDaemonCommand restarts hsulabd, so it reports the host keys sshd just created.
func restartDaemonCommand(goos string) string {
	switch goos {
	case "darwin":
		return "sudo launchctl kickstart -k system/net.hsulab.hsulabd"
	case "windows":
		return "Restart-Service hsulabd"
	}
	return "sudo systemctl restart hsulabd"
}

// localSSHD checks that this computer's sshd answers, for a login to the machine itself.
func (p Preflight) localSSHD(ctx context.Context) Check {
	if p.Local.SSHD == nil {
		return Check{Name: "sshd", State: StateOK}
	}
	if err := p.Local.SSHD(ctx); err != nil {
		return Check{Name: "sshd", State: StateFail, Code: "sshd_not_running", Message: sshdOffMessage(p.Local.GOOS, "")}
	}
	return Check{Name: "sshd", State: StateOK}
}

// certResult is the certificate check with the accounts it allows.
type certResult struct {
	check    Check
	usable   bool
	accounts []string
}

// certificate gets (with Fix) or reads the Portal certificate for host and login.
func (p Preflight) certificate(ctx context.Context, host, login string, m Machine) certResult {
	now := p.Now()
	var res CertResult
	var err error
	stored := p.Keys.StoredCert(host, login, now)
	switch {
	case login == "":
		res = CertResult{Outcome: OutcomeNotOffered, Code: "no_principals"}
	case p.Fix:
		res, err = EnsureFor(ctx, p.Remote, p.Keys, m, host, login, now)
	case stored != nil:
		res = CertResult{Outcome: OutcomeKept, Principals: stored.ValidPrincipals, ValidBefore: validBefore(stored)}
	case !m.PortalCertOn():
		res = CertResult{Outcome: OutcomeNotOffered, Code: codePortalCertOff}
	case m.NoPrincipals:
		res = CertResult{Outcome: OutcomeNotOffered, Code: "no_principals"}
	default:
		res = CertResult{Outcome: OutcomeNotOffered, Code: "certificate_missing"}
	}
	c := Check{Name: "certificate"}
	switch {
	case err != nil:
		debugf("hsulab connect ssh: certificate for %s: %v", host, err)
		c.State, c.Code, c.Message = StateWarn, "connect_unreachable", msg.T("pf_connect_unreachable")
	case res.Usable():
		c.State = StateOK
		if res.Outcome == OutcomeIssued {
			c.State = StateFixed
		}
		c.Message = msg.T("pf_cert_valid", res.ValidBefore.Local().Format("15:04"))
		return certResult{check: c, usable: true, accounts: res.Principals}
	case res.Outcome == OutcomeRateLimited:
		c.State, c.Code, c.Message = StateWarn, "rate_limited", msg.T("pf_rate_limited")
	case res.Code == codePortalCertOff && m.Mine:
		c.State, c.Code, c.Message = StateWarn, res.Code, msg.T("pf_cert_off_owner", m.Name, machinePage(p.PortalOrigin, m.Name, "ssh"))
	case res.Code == codePortalCertOff || res.Code == notOfferedCode:
		c.State, c.Code, c.Message = StateWarn, codePortalCertOff, msg.T("pf_cert_off", m.Name)
	case res.Code == "no_principals" && m.Mine:
		c.State, c.Code, c.Message = StateFail, res.Code, msg.T("pf_no_account_owner", m.Name, machinePage(p.PortalOrigin, m.Name, "ssh"))
	case res.Code == "no_principals":
		c.State, c.Code, c.Message = StateFail, res.Code, msg.T("pf_no_account", m.Name)
	case res.Code == codeAccountNotGranted:
		// The account check below explains it.
		c.State, c.Code, c.Message = StateWarn, res.Code, msg.T("pf_cert_refused", m.Name)
	case res.Code == "certificate_missing":
		c.State, c.Code, c.Message = StateWarn, res.Code, msg.T("pf_cert_missing")
	default:
		c.State, c.Code, c.Message = StateWarn, res.Code, msg.T("pf_cert_refused", m.Name)
	}
	return certResult{check: c}
}

// account checks the account ssh asks for against the certificate, and on this computer that it exists.
func (p Preflight) account(host string, m Machine, self bool, login string, cert certResult) (Check, bool) {
	if login == "" {
		return Check{}, false
	}
	c := Check{Name: "account", State: StateOK, Message: msg.T("pf_login_as", login)}
	if cert.usable && len(cert.accounts) > 0 && !slices.Contains(cert.accounts, login) {
		c.State, c.Code = StateFail, "account_not_allowed"
		c.Message = msg.T("pf_wrong_account", login, m.Name, strings.Join(cert.accounts, ", "), cert.accounts[0]+"@"+host)
		return c, true
	}
	if self && p.Local.AccountExists != nil && !p.Local.AccountExists(login) {
		c.State, c.Code, c.Message = StateFail, "account_missing", msg.T("pf_account_missing_here", login)
		return c, true
	}
	// Without a usable certificate, Connect's sshLogin says what a certificate would allow.
	if accounts := m.LoginAccounts(); cert.check.Code == codeAccountNotGranted && len(accounts) == 0 {
		c.State, c.Code, c.Message = StateFail, "account_not_allowed", msg.T("pf_account_not_granted", m.Name, login)
		return c, true
	}
	if accounts := m.LoginAccounts(); !cert.usable && len(accounts) > 0 && (!slices.Contains(accounts, login) || cert.check.Code == codeAccountNotGranted) {
		c.State, c.Code = StateFail, "account_not_allowed"
		c.Message = msg.T("pf_wrong_account", login, m.Name, strings.Join(accounts, ", "), accounts[0]+"@"+host)
		return c, true
	}
	// An account the signed policy names for this person (an administrator's root on a lab machine) is
	// theirs even when the machine reports it as a system account: the system rule only stops same-name and
	// mapped logins from landing on one by accident.
	granted := (cert.usable && slices.Contains(cert.accounts, login)) || slices.Contains(m.LoginAccounts(), login)
	// The machine's own report: the account is missing there, or is a system account it never logs in to.
	if a, ok := m.Sshd.account(login); ok && !self && (!a.System || !granted) {
		page := machinePage(p.PortalOrigin, m.Name, "ssh")
		switch {
		case a.System && m.Mine:
			c.State, c.Code, c.Message = StateFail, "account_system", msg.T("pf_account_system_owner", login, m.Name, page)
		case a.System:
			c.State, c.Code, c.Message = StateFail, "account_system", msg.T("pf_account_system", login, m.Name)
		case !a.Exists && m.Mine:
			c.State, c.Code, c.Message = StateFail, "account_missing", msg.T("pf_account_missing_owner", m.Name, login, page)
		case !a.Exists:
			c.State, c.Code, c.Message = StateFail, "account_missing", msg.T("pf_account_missing", m.Name, login)
		}
	}
	return c, true
}

// codeAccountNotGranted is Connect's refusal of a certificate for the one account asked for (PROTOCOL.md 12.28).
const codeAccountNotGranted = "ssh_account_not_granted"

// pinned reports whether the managed known_hosts already has keys for host.
func pinned(knownHosts, host string) bool {
	data, err := os.ReadFile(knownHosts)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[0] == host {
			return true
		}
	}
	return false
}

// isHostKeysUnsigned reports the host_keys_unsigned error of connectRemote.HostKeys.
func isHostKeysUnsigned(err error) bool {
	var ce *clierr.Error
	return errors.As(err, &ce) && ce.Code == "host_keys_unsigned"
}

// An explicit user avoids inheriting the source machine's OS login. Never guess between several accounts.
func suggestSSH(host, login string, accounts []string, sshd *SshdStatus) string {
	if _, ok := MachineName(host); !ok || sshd != nil && !sshd.Listening {
		return ""
	}
	if len(accounts) == 1 {
		login = accounts[0]
	}
	if !slices.Contains(accounts, login) || !policy.ValidAccount(login) {
		return ""
	}
	if a, ok := sshd.account(login); ok && !a.Exists {
		return ""
	}
	return "ssh " + login + "@" + host
}
