package sshcmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

func testEnv(t *testing.T) Env {
	t.Helper()
	home := t.TempDir()
	return Env{
		Home: home, Endpoint: filepath.Join(home, "no-daemon.sock"), Now: time.Now,
		Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}
}

func TestSetupStatusUninstallRoundTrip(t *testing.T) {
	e := testEnv(t)
	cfg := filepath.Join(e.Home, ".ssh", "config")
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	orig := []byte("Host github.com\n  User git\n")
	if err := os.WriteFile(cfg, orig, 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := Setup(context.Background(), e)
	if err != nil || rep.Action != "installed" || rep.ConfigBlock != "present" {
		t.Fatalf("setup = %+v, %v", rep, err)
	}
	again, err := Setup(context.Background(), e)
	if err != nil || again.Action != "unchanged" {
		t.Fatalf("second setup = %+v, %v", again, err)
	}
	st, err := Status(context.Background(), e)
	if err != nil || st.ConfigBlock != "present" || st.Key != "present" || st.Certificate != "none" {
		t.Fatalf("status = %+v, %v", st, err)
	}

	rem, err := Uninstall(e)
	if err != nil || rem.Action != "removed" || rem.ConfigBlock != "absent" {
		t.Fatalf("uninstall = %+v, %v", rem, err)
	}
	got, err := os.ReadFile(cfg)
	if err != nil || !bytes.Equal(got, orig) {
		t.Fatalf("config after uninstall = %q, %v", got, err)
	}
	// Setup must not change the mode the user gave the file. Windows reports 0666 for any writable
	// file whatever its ACL, so the mode can only be compared on Unix; the ssh config's ACL belongs
	// to the user's profile and Setup does not change it.
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(cfg); info.Mode().Perm() != 0o600 {
			t.Fatalf("mode changed to %v", info.Mode().Perm())
		}
	}
}

func TestUninstallWithoutSetupReportsNotInstalled(t *testing.T) {
	e := testEnv(t)
	rep, err := Uninstall(e)
	if err != nil || rep.Action != "not_installed" {
		t.Fatalf("uninstall = %+v, %v", rep, err)
	}
}

func TestProxyRefusesBadInputBeforeAnyConnection(t *testing.T) {
	e := testEnv(t)
	d := ProxyDeps{Endpoint: e.Endpoint, Stdin: e.Stdin, Stdout: e.Stdout}
	err := Proxy(context.Background(), d, "gpu1"+HostSuffix, "2222", "")
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "ssh_port_unsupported" {
		t.Fatalf("port = %v", err)
	}
	err = Proxy(context.Background(), d, "example.com", "22", "")
	if !errors.As(err, &ce) || ce.Code != "ssh_host_invalid" {
		t.Fatalf("host = %v", err)
	}
}

// errNoDeviceInTest stands in for a machine without a device key: the tests stop there.
var errNoDeviceInTest = errors.New("device_identity_unavailable")

// noDevice is a Device source with no identity, so direct tunnels stop before the relay.
func noDevice() (Device, error) { return nil, errNoDeviceInTest }

// reachable is a machine that passes the preflight: online, SSH on, the person may use it, and its host
// keys verify.
func reachable(t *testing.T) (Machine, []byte) {
	t.Helper()
	pub, priv := machineKey(t)
	m := Machine{
		ID: machineID, Name: "gpu1", GrantID: "owner", MachineKey: pub, GenesisKeyID: policy.KeyIDFor(pub),
		Online: true, CanSSH: true, SSHEnabled: true, Mine: true, OS: "linux",
	}
	return m, signedHostKeys(t, machineID, pub, priv)
}

func TestProxyWithoutDaemonNeedsADeviceIdentity(t *testing.T) {
	e := testEnv(t)
	m, doc := reachable(t)
	r := &fakeRemote{machine: m, hostKeys: doc}
	d := ProxyDeps{
		Endpoint: e.Endpoint, Remote: r, Stdin: e.Stdin, Stdout: e.Stdout,
		Device: noDevice, Dialer: &transport.Client{}, Now: time.Now, Keys: e.Keys(), KnownHosts: e.KnownHosts(),
	}
	err := Proxy(context.Background(), d, "gpu1"+HostSuffix, "22", "alice")
	var ce *clierr.Error
	if !errors.Is(err, errNoDeviceInTest) || !errors.As(err, &ce) || ce.Code != "device_not_ready" {
		t.Fatalf("direct path = %v, want device_not_ready", err)
	}
}

// TestProxyNeedsTheLogin: every tunnel is bound to the account it logs in as (PROTOCOL.md 12.28), so a proxy without
// one (ssh always passes %r) opens nothing.
func TestProxyNeedsTheLogin(t *testing.T) {
	e := testEnv(t)
	m, doc := reachable(t)
	r := &fakeRemote{machine: m, hostKeys: doc}
	d := ProxyDeps{
		Endpoint: e.Endpoint, Remote: r, Stdin: e.Stdin, Stdout: e.Stdout,
		Device: noDevice, Dialer: &transport.Client{}, Now: time.Now, Keys: e.Keys(), KnownHosts: e.KnownHosts(),
	}
	err := Proxy(context.Background(), d, "gpu1"+HostSuffix, "22", "")
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "login_required" {
		t.Fatalf("proxy without a login = %v, want login_required", err)
	}
}

func TestProxyWithoutGrantIsForbidden(t *testing.T) {
	e := testEnv(t)
	m, doc := reachable(t)
	m.CanSSH, m.Mine, m.GrantID = false, false, ""
	r := &fakeRemote{machine: m, hostKeys: doc}
	d := ProxyDeps{
		Endpoint: e.Endpoint, Remote: r, Stdin: e.Stdin, Stdout: e.Stdout, Device: noDevice,
		Dialer: &transport.Client{}, Now: time.Now, Keys: e.Keys(), KnownHosts: e.KnownHosts(),
		PortalOrigin: "https://portal.example",
	}
	var ce *clierr.Error
	err := Proxy(context.Background(), d, "gpu1"+HostSuffix, "22", "alice")
	if !errors.As(err, &ce) || ce.Code != "ssh_not_granted" || !strings.Contains(ce.Message, "https://portal.example/connect/m/gpu1") {
		t.Fatalf("no grant = %v", err)
	}
}

// The proxy records the machine's host keys only when they verify against the machine key.
func TestProxyRecordsOnlyVerifiedHostKeys(t *testing.T) {
	e := testEnv(t)
	known := filepath.Join(e.Keys().Dir, "known_hosts")
	machine, doc := reachable(t)

	run := func(hostKeys []byte) (string, error) {
		stderr := &bytes.Buffer{}
		r := &fakeRemote{machine: machine, hostKeys: hostKeys}
		d := ProxyDeps{
			Endpoint: e.Endpoint, Remote: r, Device: noDevice, Dialer: &transport.Client{},
			Now: time.Now, Stdin: e.Stdin, Stdout: e.Stdout, Stderr: stderr, KnownHosts: known, Keys: e.Keys(),
		}
		err := Proxy(context.Background(), d, "gpu1"+HostSuffix, "22", "alice")
		return stderr.String(), err
	}

	// The device identity is unavailable in this test, so the proxy stops after recording the keys.
	if _, err := run(doc); !errors.Is(err, errNoDeviceInTest) {
		t.Fatalf("proxy = %v", err)
	}
	got, err := os.ReadFile(known)
	if err != nil || !strings.HasPrefix(string(got), "gpu1"+HostSuffix+" ssh-ed25519 ") {
		t.Fatalf("known_hosts = %q, %v", got, err)
	}

	// A document with a bad signature changes nothing and stops the login with an explanation.
	if err := os.Remove(known); err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(doc), `"signature":"`, `"signature":"AAAA`, 1)
	_, err = run([]byte(tampered))
	if _, serr := os.Stat(known); !errors.Is(serr, os.ErrNotExist) {
		t.Fatal("unverified host keys were written")
	}
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "host_keys_unverified" {
		t.Fatalf("tampered = %v", err)
	}
}

// When the tunnel ends, the proxy closes its stdout (ssh reads end of file at once) and exits non-zero silently.
func TestTunnelEndClosesStdoutAndExitsSilently(t *testing.T) {
	pr, pw := io.Pipe()
	err := tunnelEnded(pw)
	if !errors.Is(err, clierr.ErrSilent) {
		t.Fatalf("tunnel end = %v, want silent exit", err)
	}
	if _, werr := pw.Write([]byte("x")); werr == nil {
		t.Fatal("stdout still open after the tunnel ended")
	}
	_ = pr.Close()
}

func TestSetupKeepsLinkedConfig(t *testing.T) {
	e := testEnv(t)
	target := filepath.Join(e.Home, "original")
	if err := os.MkdirAll(filepath.Dir(e.ConfigPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("Host other\n  User alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, e.ConfigPath()); err != nil {
		t.Skip(err)
	}
	if _, err := Setup(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Readlink(e.ConfigPath()); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(target)
	if err != nil || !HasBlock(content) || !strings.Contains(string(content), "Host other") {
		t.Fatal("lost user configuration", err)
	}
}
