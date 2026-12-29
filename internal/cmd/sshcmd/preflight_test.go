package sshcmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

const (
	portal = "https://portal.example"
	gpu1   = "gpu1" + HostSuffix
)

func TestMain(m *testing.M) {
	// The messages the tests read are the English ones, whatever the machine's language.
	i18n.Set(i18n.English)
	os.Exit(m.Run())
}

// preflightFor builds a preflight against r with this computer described by local.
func preflightFor(t *testing.T, r Remote, local Local, fix bool) Preflight {
	t.Helper()
	dir := t.TempDir()
	return Preflight{
		Remote: r, Keys: Keys{Device: testDeviceKey, Dir: dir}, KnownHosts: dir + "/known_hosts", PortalOrigin: portal,
		Local: local, Now: time.Now, Fix: fix,
	}
}

func checkNamed(rep MachineReport, name string) Check {
	for _, c := range rep.Checks {
		if c.Name == name {
			return c
		}
	}
	return Check{}
}

func sshdDown(context.Context) error { return errors.New("connection refused") }
func sshdUp(context.Context) error   { return nil }

func TestPreflightReadyMachineGetsKeysAndCertificate(t *testing.T) {
	m, doc := reachable(t)
	m.PortalCert = true
	r := &fakeRemote{machine: m, hostKeys: doc}
	pf := preflightFor(t, r, Local{DaemonUp: true}, true)
	rep, _ := pf.Run(context.Background(), gpu1, "alice")
	// The certificate is bound to this computer's device key, so its own tunnel carries the login.
	if !rep.Ready || rep.Route != RouteDirect || rep.Login != "alice" {
		t.Fatalf("report = %+v", rep)
	}
	if c := checkNamed(rep, "host_keys"); c.State != StateFixed || !pinned(pf.KnownHosts, gpu1) {
		t.Fatalf("host keys = %+v", c)
	}
	if c := checkNamed(rep, "certificate"); c.State != StateFixed || pf.Keys.StoredCert(gpu1, "alice", time.Now()) == nil {
		t.Fatalf("certificate = %+v", c)
	}
	// The second run changes nothing.
	again, _ := pf.Run(context.Background(), gpu1, "alice")
	if checkNamed(again, "host_keys").State != StateOK || checkNamed(again, "certificate").State != StateOK || len(r.signedFor) != 1 {
		t.Fatalf("second run = %+v (signed %d)", again, len(r.signedFor))
	}
}

func TestPreflightExplainsWhatToDo(t *testing.T) {
	cases := []struct {
		name   string
		edit   func(*Machine, *fakeRemote)
		local  Local
		check  string
		code   string
		phrase string
	}{
		{"not signed in", func(_ *Machine, r *fakeRemote) { r.resolveErr = clierr.ErrNotLoggedIn }, Local{}, "machine", "not_logged_in", "hsulab auth login"},
		{"unknown machine", func(_ *Machine, r *fakeRemote) { r.resolveErr = &Refusal{Status: 404, Code: "not_found"} }, Local{}, "machine", "not_found", "hsulab connect machine list"},
		{"no ssh access", func(m *Machine, _ *fakeRemote) { m.CanSSH, m.Mine = false, false }, Local{}, "access", "ssh_not_granted", portal + "/connect/m/gpu1"},
		{"ssh off, owner", func(m *Machine, _ *fakeRemote) { m.SSHEnabled = false }, Local{}, "access", "ssh_disabled", portal + "/connect/m/gpu1/ssh"},
		{"ssh reduced", func(m *Machine, _ *fakeRemote) { m.Reductions = []string{"disable_ssh"} }, Local{}, "access", "ssh_disabled", "透過 Connect 使用 SSH"},
		{"offline", func(m *Machine, _ *fakeRemote) { m.Online = false }, Local{}, "access", "machine_offline", "hsulab daemon status"},
		{"no account mapped", func(m *Machine, r *fakeRemote) {
			m.PortalCert = true
			r.refuse = &Refusal{Status: 422, Code: "no_principals"}
		}, Local{}, "certificate", "no_principals", portal + "/connect/m/gpu1/ssh"},
		{"linux without host keys", func(_ *Machine, r *fakeRemote) {
			r.hostKeys, r.hostKeysErr = nil, &Refusal{Status: 404, Code: "host_keys_not_reported"}
		}, Local{}, "host_keys", "host_keys_not_reported", "sudo systemctl enable --now ssh"},
		{"remote mac without host keys", func(m *Machine, r *fakeRemote) {
			m.OS = "darwin"
			r.hostKeys, r.hostKeysErr = nil, &Refusal{Status: 404, Code: "not_found"}
		}, Local{}, "host_keys", "host_keys_not_reported", "Remote Login"},
		{"this mac, remote login off", func(_ *Machine, r *fakeRemote) {
			r.hostKeys, r.hostKeysErr = nil, &Refusal{Status: 404, Code: "not_found"}
		}, Local{MachineID: machineID, DaemonUp: true, GOOS: "darwin", SSHD: sshdDown}, "host_keys", "sshd_not_running", "System Settings › General › Sharing › Remote Login"},
		{"this machine, keys not published yet", func(_ *Machine, r *fakeRemote) {
			r.hostKeys, r.hostKeysErr = nil, &Refusal{Status: 404, Code: "not_found"}
		}, Local{MachineID: machineID, DaemonUp: true, GOOS: "linux", SSHD: sshdUp}, "host_keys", "host_keys_not_reported", "sudo systemctl restart hsulabd"},
		{"linux reports sshd off", func(m *Machine, _ *fakeRemote) {
			m.Sshd = &SshdStatus{HostKeys: true}
		}, Local{}, "sshd", "sshd_not_running", "sshd isn't running on gpu1"},
		{"mac reports remote login off", func(m *Machine, _ *fakeRemote) {
			m.OS, m.Sshd = "darwin", &SshdStatus{}
		}, Local{}, "sshd", "sshd_not_running", "Remote Login is off on gpu1"},
		{"same-name account missing there", func(m *Machine, _ *fakeRemote) {
			m.Login = &SSHLogin{Accounts: []string{"alice"}, SameNameDefault: true}
			m.Sshd = &SshdStatus{Listening: true, HostKeys: true, Accounts: []SSHAccount{{Username: "alice"}}}
		}, Local{}, "account", "account_missing", "gpu1 has no account alice"},
		{"system account there", func(m *Machine, _ *fakeRemote) {
			m.Sshd = &SshdStatus{Listening: true, HostKeys: true, Accounts: []SSHAccount{{Username: "alice", Exists: true, System: true}}}
		}, Local{}, "account", "account_system", portal + "/connect/m/gpu1/ssh"},
		{"login outside sshLogin", func(m *Machine, _ *fakeRemote) {
			m.Login = &SSHLogin{Accounts: []string{"carol"}, SameNameDefault: true}
		}, Local{}, "account", "account_not_allowed", "ssh carol@" + gpu1},
		{"this machine, account missing", func(*Machine, *fakeRemote) {}, Local{
			MachineID: machineID, DaemonUp: true, GOOS: "linux", SSHD: sshdUp,
			AccountExists: func(string) bool { return false },
		}, "account", "account_missing", "no account alice on this computer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, doc := reachable(t)
			r := &fakeRemote{hostKeys: doc}
			tc.edit(&m, r)
			r.machine = m
			rep, _ := preflightFor(t, r, tc.local, true).Run(context.Background(), gpu1, "alice")
			c := checkNamed(rep, tc.check)
			if c.State != StateFail || c.Code != tc.code || !strings.Contains(c.Message, tc.phrase) || rep.Ready {
				t.Fatalf("%s = %+v (ready %v), want fail %s mentioning %q", tc.check, c, rep.Ready, tc.code, tc.phrase)
			}
			if strings.Contains(c.Message, tc.code) {
				t.Fatalf("the stable code is in the message: %q", c.Message)
			}
		})
	}
}

// Status asks Connect for no certificate, but still sees from the policy that no account is mapped.
func TestStatusSeesAnUnmappedOwner(t *testing.T) {
	m, doc := reachable(t)
	m.PortalCert, m.NoPrincipals = true, true
	r := &fakeRemote{machine: m, hostKeys: doc}
	rep, _ := preflightFor(t, r, Local{}, false).Run(context.Background(), gpu1, "alice")
	if c := checkNamed(rep, "certificate"); c.Code != "no_principals" || c.State != StateFail || len(r.signedFor) != 0 {
		t.Fatalf("certificate = %+v (signed %d)", c, len(r.signedFor))
	}
}

// A machine without Portal certificates is no failure: ssh uses the person's own keys.
func TestPreflightPortalCertOffIsAWarning(t *testing.T) {
	m, doc := reachable(t)
	r := &fakeRemote{machine: m, hostKeys: doc}
	rep, _ := preflightFor(t, r, Local{}, true).Run(context.Background(), gpu1, "alice")
	if c := checkNamed(rep, "certificate"); c.State != StateWarn || c.Code != codePortalCertOff || !rep.Ready {
		t.Fatalf("certificate = %+v, ready %v", c, rep.Ready)
	}
}

// The certificate names the accounts; a login as another one is explained with the command to use.
func TestPreflightWrongAccount(t *testing.T) {
	m, doc := reachable(t)
	m.PortalCert = true
	m.Login = &SSHLogin{Accounts: []string{"alice"}}
	r := &fakeRemote{machine: m, hostKeys: doc, allowed: []string{"alice"}}
	rep, _ := preflightFor(t, r, Local{}, true).Run(context.Background(), gpu1, "bob")
	c := checkNamed(rep, "account")
	if c.State != StateFail || !strings.Contains(c.Message, "ssh alice@"+gpu1) {
		t.Fatalf("account = %+v", c)
	}
}

// Keys pinned earlier keep ssh working when Connect cannot be read, so that is only a warning.
func TestPreflightHostKeysFailureWithPinnedKeysIsAWarning(t *testing.T) {
	m, doc := reachable(t)
	r := &fakeRemote{machine: m, hostKeys: doc}
	pf := preflightFor(t, r, Local{}, true)
	if rep, _ := pf.Run(context.Background(), gpu1, "alice"); !rep.Ready {
		t.Fatalf("first run = %+v", rep)
	}
	r.hostKeys = nil
	rep, _ := pf.Run(context.Background(), gpu1, "alice")
	if c := checkNamed(rep, "host_keys"); c.State != StateWarn || !rep.Ready {
		t.Fatalf("host keys = %+v", c)
	}
}

func TestPreflightRoutes(t *testing.T) {
	m, doc := reachable(t)
	r := &fakeRemote{machine: m, hostKeys: doc}
	for _, tc := range []struct {
		local  Local
		device string
		want   string
	}{
		{Local{MachineID: machineID, DaemonUp: true, SSHD: sshdUp}, testDeviceKey, RouteLocal},
		{Local{MachineID: "another", DaemonUp: true}, testDeviceKey, RouteDirect},
		{Local{MachineID: "another", DaemonUp: true}, "", RouteDaemon},
		{Local{}, testDeviceKey, RouteDirect},
		{Local{}, "", RouteDirect},
	} {
		pf := preflightFor(t, r, tc.local, false)
		pf.Keys.Device = tc.device
		rep, _ := pf.Run(context.Background(), gpu1, "alice")
		if rep.Route != tc.want {
			t.Errorf("local %+v device %q: route %q, want %q", tc.local, tc.device, rep.Route, tc.want)
		}
	}
	// This computer being offline for Connect does not stop a login to itself.
	m.Online = false
	r.machine = m
	rep, _ := preflightFor(t, r, Local{MachineID: machineID, DaemonUp: true, SSHD: sshdUp}, false).Run(context.Background(), gpu1, "alice")
	if !rep.Ready {
		t.Fatalf("self while offline = %+v", rep)
	}
}

// fakeSSHD answers like sshd with a banner, then ends the session.
func fakeSSHD(t *testing.T) func(context.Context) (net.Conn, error) {
	t.Helper()
	return func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			_, _ = server.Write([]byte("SSH-2.0-OpenSSH_test\r\n"))
			_ = server.Close()
		}()
		return client, nil
	}
}

// A login to the computer you are on goes to its own sshd, after the same host-key pinning.
func TestProxyToThisComputerUsesItsOwnSSHD(t *testing.T) {
	e := testEnv(t)
	m, doc := reachable(t)
	r := &fakeRemote{machine: m, hostKeys: doc}
	stdout := &closeBuffer{}
	d := ProxyDeps{
		Endpoint: e.Endpoint, Remote: r, Now: time.Now, Stdin: strings.NewReader(""), Stdout: stdout,
		Stderr: &bytes.Buffer{}, KnownHosts: e.KnownHosts(), Keys: e.Keys(),
		Local: func(context.Context) Local {
			return Local{MachineID: machineID, DaemonUp: true, GOOS: "darwin", SSHD: sshdUp}
		},
		DialLocalSSHD: fakeSSHD(t),
	}
	err := Proxy(context.Background(), d, gpu1, "22", "")
	if !errors.Is(err, clierr.ErrSilent) {
		t.Fatalf("proxy = %v", err)
	}
	if !strings.HasPrefix(stdout.String(), "SSH-2.0-OpenSSH_test") || !pinned(e.KnownHosts(), gpu1) {
		t.Fatalf("stdout = %q, pinned %v", stdout.String(), pinned(e.KnownHosts(), gpu1))
	}
}

func TestProxyExplainsAClosedLocalSSHD(t *testing.T) {
	e := testEnv(t)
	m, doc := reachable(t)
	r := &fakeRemote{machine: m, hostKeys: doc}
	d := ProxyDeps{
		Endpoint: e.Endpoint, Remote: r, Now: time.Now, Stdin: strings.NewReader(""), Stdout: &closeBuffer{},
		KnownHosts: e.KnownHosts(), Keys: e.Keys(),
		// The preflight saw sshd up; it stopped before the connection.
		Local: func(context.Context) Local {
			return Local{MachineID: machineID, DaemonUp: true, GOOS: "darwin", SSHD: sshdUp}
		},
		DialLocalSSHD: func(context.Context) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	}
	stderr := &bytes.Buffer{}
	err := explain(stderr, Proxy(context.Background(), d, gpu1, "22", ""))
	if !errors.Is(err, clierr.ErrSilent) {
		t.Fatalf("proxy = %v", err)
	}
	want := "hsulab: Remote Login is off on this Mac. Turn it on: System Settings › General › Sharing › Remote Login (sshd_not_running)\n"
	if stderr.String() != want {
		t.Fatalf("stderr = %q\nwant     %q", stderr.String(), want)
	}
}

// When Connect cannot be read and no key is pinned, the transient reason is the only line, not a later
// error from a route that cannot work.
func TestProxyStopsOnTransientFailureWithoutPinnedKeys(t *testing.T) {
	e := testEnv(t)
	r := &fakeRemote{resolveErr: &RateLimited{Status: 429}}
	stderr := &bytes.Buffer{}
	d := ProxyDeps{
		Endpoint: e.Endpoint, Remote: r, Now: time.Now, Stdin: strings.NewReader(""), Stdout: &closeBuffer{},
		Stderr: stderr, KnownHosts: e.KnownHosts(), Keys: e.Keys(),
	}
	err := Proxy(context.Background(), d, gpu1, "22", "")
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "rate_limited" || ce.Exit != clierr.ExitRateLimited || stderr.Len() != 0 {
		t.Fatalf("proxy = %v, stderr %q", err, stderr.String())
	}
}

// A tunnel that ends before sshd sent a byte is explained: the machine's sshd did not answer.
func TestTunnelWithoutAnswerIsExplained(t *testing.T) {
	d := ProxyDeps{Stdin: strings.NewReader(""), Stdout: &closeBuffer{}}
	m := Machine{Name: "gpu1", OS: "linux"}
	err := d.spliceTunnel(context.Background(), m, strings.NewReader(""), io.Discard, func() {}, func() {})
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "sshd_no_answer" || !strings.Contains(ce.Message, "systemctl") {
		t.Fatalf("empty tunnel = %v", err)
	}
	// A fresh stdin: the first splice's stdin copier may still be running, as in the real proxy.
	d.Stdin = strings.NewReader("")
	err = d.spliceTunnel(context.Background(), m, strings.NewReader("SSH-2.0-x\r\n"), io.Discard, func() {}, func() {})
	if !errors.Is(err, clierr.ErrSilent) {
		t.Fatalf("answered tunnel = %v", err)
	}
}

// A proxy failure is one line for the person, never JSON: ssh shows it right above "Connection closed".
func TestExplainPrintsOneLine(t *testing.T) {
	stderr := &bytes.Buffer{}
	err := explain(stderr, &clierr.Error{Exit: clierr.ExitForbidden, Code: "ssh_disabled", Message: "SSH is off for gpu1"})
	if stderr.String() != "hsulab: SSH is off for gpu1 (ssh_disabled)\n" {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if ce := clierr.AsError(err); ce.Exit != clierr.ExitForbidden || !errors.Is(err, clierr.ErrSilent) {
		t.Fatalf("exit = %v", err)
	}
}

// Setup signs in, prepares direct tunnels when no hsulabd runs, and checks every SSH machine.
func TestSetupChecksEveryMachine(t *testing.T) {
	e := testEnv(t)
	m, doc := reachable(t)
	m.PortalCert = true
	r := &fakeRemote{machine: m, hostKeys: doc}
	var signedIn, deviceReady bool
	e.Remote = r
	e.PortalOrigin = portal
	e.SignIn = func(context.Context) error { signedIn = true; return nil }
	e.Device = func() (Device, error) { return testDevice{}, nil }
	e.EnsureDevice = func(context.Context) error { deviceReady = true; r.chained = true; return nil }
	e.LoginFor = func(string) string { return "alice" }

	rep, err := Setup(context.Background(), e)
	if err != nil || !signedIn || !deviceReady {
		t.Fatalf("setup = %+v, %v (signed in %v, device %v)", rep, err, signedIn, deviceReady)
	}
	if len(rep.Machines) != 1 || !rep.Machines[0].Ready || rep.Key != "present" || rep.KnownHosts != 1 || rep.Certificate != "1 valid" {
		t.Fatalf("report = %+v", rep)
	}
	if len(rep.Checks) != 1 || rep.Checks[0].State != StateFixed {
		t.Fatalf("checks = %+v", rep.Checks)
	}
	st, err := Status(context.Background(), e)
	if err != nil || len(st.Machines) != 1 || !st.Machines[0].Ready || st.Machines[0].Route != RouteDirect {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if lines := machineLines(st.Machines[0]); lines[0] != "configured, connection untested: ssh "+gpu1+" · logs in as alice" {
		t.Fatalf("lines = %q", lines)
	}
	// Uninstall removes the per-machine certificates too; the key stays.
	if _, err := Uninstall(e); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.Keys().CertDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("certificates left after uninstall")
	}
}

// closeBuffer is a stdout that records what was written and accepts Close.
type closeBuffer struct{ bytes.Buffer }

func (c *closeBuffer) Close() error { return nil }

// testDeviceKey is the key ID of testDevice.
const testDeviceKey = "sha256:test"

// testDevice is a device identity that is never dialed.
type testDevice struct{}

func (testDevice) KeyID() string                            { return testDeviceKey }
func (testDevice) Noise() noise.Keypair                     { return noise.Keypair{} }
func (testDevice) TLSConfig(time.Time) (*tls.Config, error) { return &tls.Config{}, nil }

// An administrator's root on a lab machine is named by the signed policy (sshLogin), so the machine
// reporting root as a system account does not stop it; the system rule is for same-name and mapped logins.
func TestPreflightGrantedSystemAccountIsAllowed(t *testing.T) {
	m, doc := reachable(t)
	m.Login = &SSHLogin{Accounts: []string{"root"}}
	m.Sshd = &SshdStatus{Listening: true, HostKeys: true, Accounts: []SSHAccount{{Username: "root", Exists: true, System: true}}}
	r := &fakeRemote{machine: m, hostKeys: doc}
	rep, _ := preflightFor(t, r, Local{}, true).Run(context.Background(), gpu1, "root")
	if c := checkNamed(rep, "account"); c.State == StateFail {
		t.Fatalf("account = %+v", c)
	}
}

func TestSuggestSSH(t *testing.T) {
	host := "gpu1" + HostSuffix
	if cmd := suggestSSH(host, "user", []string{"alice"}, nil); cmd != "ssh alice@"+host {
		t.Fatal(cmd)
	}
	if suggestSSH(host, "user", []string{"alice", "bob"}, nil) != "" || suggestSSH(host, "user", []string{"alice"}, &SshdStatus{Listening: true, Accounts: []SSHAccount{{Username: "alice"}}}) != "" || suggestSSH(host, "user", []string{"a b"}, nil) != "" {
		t.Fatal("ambiguous, missing or invalid login suggested")
	}
}
