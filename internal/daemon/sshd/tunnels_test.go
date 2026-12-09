package sshd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

const (
	tunnelUser = "11111111-1111-4111-8111-111111111111"
	tunnelDev  = "sha256:aa"
	// deadPID is a process ID no live process holds, on every platform the tests run on.
	deadPID = 2000000011
)

var (
	clientEP = netip.MustParseAddrPort("127.0.0.1:50321")
	serverEP = netip.MustParseAddrPort("127.0.0.1:22")
	// clientWords is sshd's %C value split the way the helper receives it.
	clientWords = []string{"127.0.0.1", "50321", "127.0.0.1", "22"}
)

// writeTestTunnels publishes one tunnel table from a process that is alive (this test).
func writeTestTunnels(t *testing.T, path string, entries ...TunnelEntry) {
	t.Helper()
	data, err := json.Marshal(TunnelFile{Version: TunnelsVersion, PID: os.Getpid(), PIDStart: selfStart(t), Instance: "test", Tunnels: entries})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func newTestTable(t *testing.T) (*TunnelTable, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ssh_tunnels.json")
	tt, err := NewTunnelTable(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	return tt, path
}

func aliceRequester() policystore.Requester {
	return policystore.Requester{UserID: tunnelUser, DeviceKeyID: tunnelDev, RootKeyID: testRoot}
}

// The table keeps tunnels in memory always, but publishes them only while the mode is active, so a
// disabled mode leaves no file behind. Close removes the entry from the file.
func TestTunnelTablePublishesOnlyWhileActive(t *testing.T) {
	tt, path := newTestTable(t)
	if err := tt.Open(clientEP, serverEP, aliceRequester(), "g-active"); err != nil {
		t.Fatal(err)
	}
	if fileExists(path) {
		t.Fatal("an inactive table wrote a file")
	}
	if err := tt.SetActive(true); err != nil {
		t.Fatal(err)
	}
	f, err := ReadTunnels(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Tunnels) != 1 || f.Tunnels[0].Client != clientEP || f.Tunnels[0].UserID != tunnelUser ||
		f.Tunnels[0].GrantID != "g-active" || f.Tunnels[0].RootKeyID != testRoot || f.PID != os.Getpid() {
		t.Fatalf("published table = %+v", f)
	}
	tt.Close(clientEP)
	if f, _ := ReadTunnels(path); len(f.Tunnels) != 0 {
		t.Fatalf("closed tunnel still published: %+v", f.Tunnels)
	}
}

// A tunnel opened before the mode is turned on is published by the activation itself.
func TestTunnelTablePublishesOpenTunnelsOnActivation(t *testing.T) {
	tt, path := newTestTable(t)
	if err := tt.Open(clientEP, serverEP, aliceRequester(), "g-active"); err != nil {
		t.Fatal(err)
	}
	if err := tt.SetActive(true); err != nil {
		t.Fatal(err)
	}
	if f, _ := ReadTunnels(path); len(f.Tunnels) != 1 {
		t.Fatalf("activation published %+v", f.Tunnels)
	}
}

// Reset empties a file left by an earlier process. A missing file stays missing.
func TestTunnelTableResetClearsStaleFile(t *testing.T) {
	tt, path := newTestTable(t)
	if err := tt.Reset(); err != nil || fileExists(path) {
		t.Fatalf("reset with no file: err=%v exists=%v", err, fileExists(path))
	}
	writeTestTunnels(t, path, TunnelEntry{Client: clientEP, Server: serverEP, UserID: tunnelUser, GrantID: "g-active"})
	if err := tt.Reset(); err != nil {
		t.Fatal(err)
	}
	if f, _ := ReadTunnels(path); len(f.Tunnels) != 0 || f.PID != os.Getpid() {
		t.Fatalf("reset kept %+v", f)
	}
}

// An IPv4-mapped IPv6 endpoint is the same tunnel as its IPv4 form.
func TestParseEndpointForms(t *testing.T) {
	cases := []struct {
		name   string
		words  []string
		client netip.AddrPort
		ok     bool
	}{
		{"separate words", clientWords, clientEP, true},
		{"one argument", []string{"127.0.0.1 50321 127.0.0.1 22"}, clientEP, true},
		{"mapped client", []string{"::ffff:127.0.0.1", "50321", "127.0.0.1", "22"}, clientEP, true},
		{"missing (old drop-in)", nil, netip.AddrPort{}, false},
		{"partial", []string{"127.0.0.1", "50321"}, netip.AddrPort{}, false},
		{"bad address", []string{"nonsense", "50321", "127.0.0.1", "22"}, netip.AddrPort{}, false},
		{"port zero", []string{"127.0.0.1", "0", "127.0.0.1", "22"}, netip.AddrPort{}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client, server, ok := ParseEndpoint(c.words)
			if ok != c.ok || (ok && (client != c.client || server != serverEP)) {
				t.Fatalf("ParseEndpoint(%q) = %v %v %v", c.words, client, server, ok)
			}
		})
	}
}

// A table whose hsulabd process has exited (a crash, a restart that did not rewrite it) is refused.
func TestFindTunnelRefusesStaleTable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the principals helper does not run on Windows")
	}
	f := TunnelFile{Version: TunnelsVersion, PID: os.Getpid(), PIDStart: selfStart(t), Tunnels: []TunnelEntry{{Client: clientEP, Server: serverEP, UserID: tunnelUser, GrantID: "g-active"}}}
	if _, reason := FindTunnel(f, clientEP, serverEP); reason != "" {
		t.Fatalf("live table refused: %s", reason)
	}
	f.PID = deadPID
	if _, reason := FindTunnel(f, clientEP, serverEP); reason != ReasonTunnelStale {
		t.Fatalf("dead hsulabd table: %s", reason)
	}
}

func TestFindTunnelMatchesBothEndpoints(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the principals helper does not run on Windows")
	}
	f := TunnelFile{Version: TunnelsVersion, PID: os.Getpid(), PIDStart: selfStart(t), Tunnels: []TunnelEntry{{Client: clientEP, Server: serverEP, UserID: tunnelUser, GrantID: "g-active"}}}
	if _, reason := FindTunnel(f, netip.MustParseAddrPort("127.0.0.1:50999"), serverEP); reason != ReasonNoTunnel {
		t.Fatalf("other client port: %s", reason)
	}
	if _, reason := FindTunnel(f, clientEP, netip.MustParseAddrPort("10.70.50.1:22")); reason != ReasonNoTunnel {
		t.Fatalf("other server endpoint: %s", reason)
	}
	mapped := netip.MustParseAddrPort("[::ffff:127.0.0.1]:50321")
	if _, reason := FindTunnel(f, mapped, serverEP); reason != "" {
		t.Fatalf("mapped client endpoint refused: %s", reason)
	}
}

// The tunnel must be the one the certificate names: same user, same grant, same chain root.
func TestDecideRequiresTheCarryingTunnel(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	idx := testIndex(true)
	key := tunnelUser + ":g-active:" + tunnelDev
	tunnel := func(mod func(*TunnelEntry)) Carrier {
		e := TunnelEntry{UserID: tunnelUser, GrantID: "g-active", RootKeyID: testRoot}
		if mod != nil {
			mod(&e)
		}
		return Carrier{Entry: e}
	}
	cases := []struct {
		name    string
		carrier Carrier
		code    string
	}{
		{"matching tunnel", tunnel(nil), ReasonActive},
		{"tunnel of another user", tunnel(func(e *TunnelEntry) { e.UserID = "22222222-2222-4222-8222-222222222222" }), ReasonTunnelUserMismatch},
		{"tunnel of another grant", tunnel(func(e *TunnelEntry) { e.GrantID = "g-device" }), ReasonTunnelGrantMismatch},
		{"tunnel in another chain root", tunnel(func(e *TunnelEntry) { e.RootKeyID = "sha256:someone-else" }), ReasonTunnelRootMismatch},
		{"direct connection (no tunnel)", Carrier{Reason: ReasonNoTunnel}, ReasonNoTunnel},
		{"old drop-in (no %C)", Carrier{Reason: ReasonMissingEndpoint}, ReasonMissingEndpoint},
		{"no table", Carrier{Reason: ReasonTunnelsUnavailable}, ReasonTunnelsUnavailable},
		{"table of an exited hsulabd", Carrier{Reason: ReasonTunnelStale}, ReasonTunnelStale},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			accounts, code := Decide(idx, key, "alice", now, c.carrier)
			if code != c.code {
				t.Fatalf("code = %q, want %q", code, c.code)
			}
			if (code == ReasonActive) != (len(accounts) == 1) {
				t.Fatalf("accounts = %v for code %q", accounts, code)
			}
		})
	}
}

// For the owner and for administrators the tunnel must be the owner's or that administrator's own.
func TestDecideOwnerAndAdminTunnels(t *testing.T) {
	now := time.Now()
	const adminID = "6c9d4d0e-2b6f-4d55-9b7a-3d1e2f4a5b6c"
	idx := Index{Version: IndexVersion, Enabled: true, Entries: []IndexEntry{
		{GrantID: policystore.GrantOwner, UserID: tunnelUser, RootKeyID: testRoot, Accounts: []string{"alice"}},
		{GrantID: policystore.GrantAdmin, UserID: adminID, Accounts: []string{"root"}},
	}}
	ownerKey := tunnelUser + ":" + policystore.GrantOwner + ":" + tunnelDev
	adminKey := adminID + ":" + policystore.GrantAdmin + ":" + tunnelDev

	owner := Carrier{Entry: TunnelEntry{UserID: tunnelUser, GrantID: policystore.GrantOwner, RootKeyID: testRoot}}
	if _, code := Decide(idx, ownerKey, "alice", now, owner); code != ReasonActive {
		t.Fatalf("owner through the owner's tunnel: %s", code)
	}
	if _, code := Decide(idx, ownerKey, "alice", now, Carrier{Entry: TunnelEntry{UserID: tunnelUser, GrantID: policystore.GrantOwner, RootKeyID: "sha256:other"}}); code != ReasonTunnelRootMismatch {
		t.Fatalf("owner through another chain: %s", code)
	}
	if _, code := Decide(idx, ownerKey, "alice", now, Carrier{Entry: TunnelEntry{UserID: tunnelUser, GrantID: policystore.GrantAdmin}}); code != ReasonTunnelGrantMismatch {
		t.Fatalf("owner certificate on an admin tunnel: %s", code)
	}

	// An administrator's chain is not pinned, so its tunnel is matched by user and grant only.
	admin := Carrier{Entry: TunnelEntry{UserID: adminID, GrantID: policystore.GrantAdmin, RootKeyID: "sha256:any-chain"}}
	if got, code := Decide(idx, adminKey, "root", now, admin); code != ReasonActive || len(got) != 1 {
		t.Fatalf("admin through the admin's tunnel: %v %s", got, code)
	}
	// Another administrator's tunnel cannot carry this administrator's certificate.
	other := Carrier{Entry: TunnelEntry{UserID: tunnelUser, GrantID: policystore.GrantAdmin}}
	if _, code := Decide(idx, adminKey, "root", now, other); code != ReasonTunnelUserMismatch {
		t.Fatalf("admin certificate on another administrator's tunnel: %s", code)
	}
}

// The helper answers from the tunnel only when sshd passes %C and a live tunnel matches it.
func TestRunPrincipalsNeedsTheCarryingTunnel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the principals helper does not run on Windows")
	}
	dir := t.TempDir()
	index := filepath.Join(dir, "ssh_principals.json")
	tunnels := filepath.Join(dir, "ssh_tunnels.json")
	if _, err := WriteIndex(index, testIndex(true)); err != nil {
		t.Fatal(err)
	}
	writeTestTunnels(t, tunnels, TunnelEntry{Client: clientEP, Server: serverEP, UserID: tunnelUser, GrantID: "g-active", RootKeyID: testRoot})
	key := tunnelUser + ":g-active:" + tunnelDev

	run := func(path string, endpoint []string) (string, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		RunPrincipals(index, path, "alice", key, endpoint, time.Now(), &out, &errOut)
		return out.String(), strings.TrimSpace(errOut.String())
	}
	if out, errOut := run(tunnels, clientWords); out != "alice\n" || errOut != "hsulabd-principals: active" {
		t.Fatalf("live tunnel: out=%q err=%q", out, errOut)
	}
	if out, errOut := run(tunnels, nil); out != "" || errOut != "hsulabd-principals: "+ReasonMissingEndpoint {
		t.Fatalf("old drop-in without %%C: out=%q err=%q", out, errOut)
	}
	lan := []string{"10.70.1.5", "40000", "10.70.50.1", "22"}
	if out, errOut := run(tunnels, lan); out != "" || errOut != "hsulabd-principals: "+ReasonNoTunnel {
		t.Fatalf("direct LAN login: out=%q err=%q", out, errOut)
	}
	if out, errOut := run(filepath.Join(dir, "absent.json"), clientWords); out != "" || errOut != "hsulabd-principals: "+ReasonTunnelsUnavailable {
		t.Fatalf("no table: out=%q err=%q", out, errOut)
	}
	writeTestTunnels(t, tunnels, TunnelEntry{Client: clientEP, Server: serverEP, UserID: tunnelUser, GrantID: "g-active", RootKeyID: testRoot})
	stale := TunnelFile{Version: TunnelsVersion, PID: deadPID, Tunnels: []TunnelEntry{{Client: clientEP, Server: serverEP, UserID: tunnelUser, GrantID: "g-active", RootKeyID: testRoot}}}
	data, _ := json.Marshal(stale)
	if err := os.WriteFile(tunnels, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, errOut := run(tunnels, clientWords); out != "" || errOut != "hsulabd-principals: "+ReasonTunnelStale {
		t.Fatalf("exited hsulabd: out=%q err=%q", out, errOut)
	}
}

// An index written before version 2 has no chain roots, so the tunnel check cannot run on it: refused.
func TestOlderIndexIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh_principals.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"machineId":"m","enabled":true,"entries":[{"grantId":"g-active","userId":"`+tunnelUser+`","accounts":["alice"]}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	RunPrincipals(path, filepath.Join(t.TempDir(), "none.json"), "alice", tunnelUser+":g-active:"+tunnelDev, clientWords, time.Now(), &out, &errOut)
	if out.Len() != 0 || strings.TrimSpace(errOut.String()) != "hsulabd-principals: index_unavailable" {
		t.Fatalf("version 1 index: out=%q err=%q", out.String(), errOut.String())
	}
}

// The drop-in passes sshd's %C to the helper, and the helper passes every argument on.
func TestDropInPassesConnectionEndpoint(t *testing.T) {
	want := "AuthorizedPrincipalsCommand " + HelperFile + " %u %i %C\n"
	if !strings.Contains(string(DropIn()), want) {
		t.Fatalf("drop-in = %q, want %q", DropIn(), want)
	}
	if !strings.Contains(string(HelperScript("/usr/local/libexec/hsulabd/hsulab")), `ssh principals "$@"`) {
		t.Fatalf("helper does not pass every argument: %q", HelperScript("/usr/local/libexec/hsulabd/hsulab"))
	}
}

// Reconcile publishes the table with the other files, and Disable removes it.
func TestReconcilePublishesAndDisableRemovesTunnelTable(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	root := sshdRoot(t)
	r := newFakeRunner()
	effectiveOK(r)
	p := Paths{Root: root}
	tt, err := NewTunnelTable(p.Tunnels(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ledger := service.NewLedger(filepath.Join(t.TempDir(), "ledger.json"))
	m := NewMode(Options{
		Paths: p, GOOS: "linux", Binary: "/usr/local/libexec/hsulabd/hsulab",
		Policy: w.store, Ledger: ledger, Runner: r, Tunnels: tt,
		FetchCA: func(context.Context) ([]byte, error) { return caLine(), nil }, Now: time.Now,
	})
	if err := m.Reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !fileExists(p.Tunnels()) {
		t.Fatal("tunnel table not published")
	}
	if entries, _ := ledger.Entries(); len(entries) != 5 {
		t.Fatalf("ledger = %+v, want the four files and the tunnel table", entries)
	}
	if got, _ := os.ReadFile(p.DropIn()); !strings.Contains(string(got), "%C") {
		t.Fatalf("drop-in written without %%C: %q", got)
	}
	if err := m.Disable(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fileExists(p.Tunnels()) || fileExists(p.Index()) {
		t.Fatal("disable left the tunnel table or index behind")
	}
}

// With the signed roster in force an administrator's index entry pins its chain root, so the tunnel must come through
// that root. A legacy administrator entry (no root) keeps the user and grant check only.
func TestDecideAdminTunnelRootFromRoster(t *testing.T) {
	now := time.Now()
	const adminID = "6c9d4d0e-2b6f-4d55-9b7a-3d1e2f4a5b6c"
	const adminRoot = "sha256:admin-roster-root"
	key := adminID + ":" + policystore.GrantAdmin + ":" + tunnelDev
	pinned := Index{Version: IndexVersion, Enabled: true, Entries: []IndexEntry{
		{GrantID: policystore.GrantAdmin, UserID: adminID, RootKeyID: adminRoot, Accounts: []string{"root"}},
	}}
	admin := func(root string) Carrier {
		return Carrier{Entry: TunnelEntry{UserID: adminID, GrantID: policystore.GrantAdmin, RootKeyID: root}}
	}
	if got, code := Decide(pinned, key, "root", now, admin(adminRoot)); code != ReasonActive || len(got) != 1 {
		t.Fatalf("administrator through the rostered root: %v %s", got, code)
	}
	if _, code := Decide(pinned, key, "root", now, admin("sha256:another-chain")); code != ReasonTunnelRootMismatch {
		t.Fatalf("administrator through another chain of the same user: %s", code)
	}
	legacy := Index{Version: IndexVersion, Enabled: true, Entries: []IndexEntry{
		{GrantID: policystore.GrantAdmin, UserID: adminID, Accounts: []string{"root"}},
	}}
	if got, code := Decide(legacy, key, "root", now, admin("sha256:any")); code != ReasonActive || len(got) != 1 {
		t.Fatalf("legacy administrator entry refused: %v %s", got, code)
	}
}

// A write that fails once is retried, and the table keeps publishing: the closed entry is gone.
func TestTunnelCloseRetriesOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ssh_tunnels.json")
	tab, err := NewTunnelTable(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tab.SetActive(true); err != nil {
		t.Fatal(err)
	}
	if err := tab.Open(clientEP, serverEP, policystore.Requester{UserID: tunnelUser, RootKeyID: "sha256:root"}, "g-active"); err != nil {
		t.Fatal(err)
	}
	real := tab.publish
	fails := 1
	tab.publish = func(p string, data []byte, mode os.FileMode) (bool, error) {
		if fails > 0 {
			fails--
			return false, errors.New("injected write failure")
		}
		return real(p, data, mode)
	}
	tab.Close(clientEP)
	if fails != 0 {
		t.Fatal("the failed write was not retried")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("table removed after a successful retry: %v", err)
	}
	if f := readTunnelsFile(t, path); len(f.Tunnels) != 0 {
		t.Fatalf("closed tunnel still listed: %+v", f.Tunnels)
	}
}

// When the retry fails too, the table file is removed before Close returns, so the helper refuses logins.
func TestTunnelCloseRemovesTableWhenWritesKeepFailing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ssh_tunnels.json")
	tab, err := NewTunnelTable(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tab.SetActive(true); err != nil {
		t.Fatal(err)
	}
	if err := tab.Open(clientEP, serverEP, policystore.Requester{UserID: tunnelUser, RootKeyID: "sha256:root"}, "g-active"); err != nil {
		t.Fatal(err)
	}
	tab.publish = func(string, []byte, os.FileMode) (bool, error) { return false, errors.New("injected write failure") }
	tab.Close(clientEP)
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("table file survived two failed writes: %v", err)
	}
}

func readTunnelsFile(t *testing.T, path string) TunnelFile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f TunnelFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// selfStart is this test process's start time, the value a table written by it records.
func selfStart(t *testing.T) int64 {
	t.Helper()
	start, err := procStart(os.Getpid())
	if err != nil {
		t.Skipf("process start time unavailable: %v", err)
	}
	return start
}

// A pid that is alive but whose start time differs (the pid was reused) is refused as a stale table.
func TestFindTunnelRefusesReusedPID(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the principals helper does not run on Windows")
	}
	f := TunnelFile{Version: TunnelsVersion, PID: os.Getpid(), PIDStart: selfStart(t) + 1, Tunnels: []TunnelEntry{{Client: clientEP, Server: serverEP, UserID: tunnelUser, GrantID: "g-active"}}}
	path := filepath.Join(t.TempDir(), "ssh_tunnels.json")
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	read, err := ReadTunnels(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, reason := FindTunnel(read, clientEP, serverEP); reason != ReasonTunnelStale {
		t.Fatalf("reused pid: reason = %q, want %q", reason, ReasonTunnelStale)
	}
}
