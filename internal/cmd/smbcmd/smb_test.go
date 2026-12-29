package smbcmd

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/connectview"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

const (
	machineID = "00000000-0000-4000-8000-000000000003"
	secret    = `P@ss w,"$1\x`
	host      = "10.77.0.3"
)

// calls records every tool run, and fails the test when a password is anywhere but on stdin.
type calls struct {
	t    *testing.T
	list []command
}

func (c *calls) add(cmd command) {
	c.t.Helper()
	line := cmd.Name + " " + strings.Join(cmd.Args, " ")
	for _, form := range []string{secret, "new-secret", hex.EncodeToString([]byte(secret)), hex.EncodeToString([]byte("new-secret"))} {
		if strings.Contains(line, form) {
			c.t.Fatalf("password in the arguments: %s", line)
		}
	}
	c.list = append(c.list, cmd)
}

func (c *calls) count(part string) int {
	n := 0
	for _, cmd := range c.list {
		if strings.Contains(cmd.Name+" "+strings.Join(cmd.Args, " "), part) {
			n++
		}
	}
	return n
}

// fakeMac is macOS as far as macMounter sees it: a Keychain, the mount table and NetFS.
type fakeMac struct {
	calls
	keychain map[string]string // account -> password
	mounts   map[string]string // share -> path
	password string            // what the server accepts
}

func arg(args []string, flag string) string {
	if i := slices.Index(args, flag); i >= 0 && i+1 < len(args) {
		return args[i+1]
	}
	return ""
}

func (m *fakeMac) run(_ context.Context, c command) (string, string, error) {
	m.add(c)
	switch filepath.Base(c.Name) + " " + c.Args[0] {
	case "security find-internet-password":
		password, ok := m.keychain[arg(c.Args, "-a")]
		if !ok {
			return "", "could not be found", errors.New("exit status 44")
		}
		if slices.Contains(c.Args, "-g") {
			return "", "password: 0x" + strings.ToUpper(hex.EncodeToString([]byte(password))) + "  \"...\"\n", nil
		}
	case "security delete-internet-password":
		delete(m.keychain, arg(c.Args, "-a"))
	case "security -i":
		words := strings.Split(strings.TrimSpace(c.Stdin), `" "`)
		password, err := hex.DecodeString(strings.Trim(words[slices.Index(words, "-X")+1], `"`))
		if err != nil {
			m.t.Fatal(err)
		}
		m.keychain[words[slices.Index(words, "-a")+1]] = string(password)
	case "launchctl bootout", "launchctl bootstrap":
	case "mount -t":
		var out strings.Builder
		out.WriteString("//someone@192.0.2.9/home on /Volumes/theirs (smbfs, nodev)\n")
		for name, path := range m.mounts {
			fmt.Fprintf(&out, "//hsu_a@%s/%s on %s (smbfs, nodev, nosuid, mounted by me)\n", host, strings.ReplaceAll(name, " ", "%20"), path)
		}
		return out.String(), "", nil
	default:
		if filepath.Base(c.Name) == "umount" {
			for name, path := range m.mounts {
				if path == c.Args[0] {
					delete(m.mounts, name)
				}
			}
			return "", "", nil
		}
		m.t.Fatalf("unexpected command %+v", c)
	}
	return "", "", nil
}

func (m *fakeMac) mountURL(url, _, password string) (string, int) {
	if password != m.password {
		return "", macAuth
	}
	name := strings.ReplaceAll(url[strings.LastIndex(url, "/")+1:], "%20", " ")
	m.mounts[name] = "/Volumes/" + name
	return m.mounts[name], 0
}

const (
	selfID     = "00000000-0000-4000-8000-000000000001"
	selfSource = "10.77.0.1"
)

// meshConn is a connection that starts at address.
type meshConn struct {
	net.Conn
	address string
}

func (c meshConn) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.address + ":50000"))
}

type env struct {
	*deps
	source  string // where connections start
	onMesh  bool   // the Connect interface is up
	address string // what Connect says the machine's address is
	mac     *fakeMac
	typed   []string // answers to the hidden prompt
	asked   int
	joined  bool
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	streams, _, _, _ := iostreams.Test()
	mac := &fakeMac{calls: calls{t: t}, keychain: map[string]string{}, mounts: map[string]string{}, password: secret}
	e := &env{mac: mac, joined: true, source: selfSource, onMesh: true, address: host}
	e.deps = &deps{
		f:         &cmdutil.Factory{IOStreams: streams},
		statePath: filepath.Join(dir, "connect-smb.json"),
		mount:     &macMounter{run: mac.run, mountURL: mac.mountURL, item: launchAgent(dir, "/opt/hsulab", dir)},
		network: connectview.Network{
			Computer: func(context.Context) connectview.Computer {
				return connectview.Computer{Joined: e.joined, MachineID: selfID}
			},
			Lookup: func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") },
			Dial: func(context.Context, string) (net.Conn, error) {
				here, there := net.Pipe()
				t.Cleanup(func() { _ = there.Close() })
				return meshConn{here, e.source}, nil
			},
			OnMesh: func(address string) bool { return e.onMesh && address == selfSource },
		},
		signIn: func(context.Context) error { return nil },
		view: func(context.Context, string) (connectview.View, error) {
			return connectview.View{
				Machines:  []connectview.Machine{{ID: machineID, Name: "nas", Online: true, Address: e.address}},
				Addresses: map[string]string{selfID: selfSource, machineID: e.address},
			}, nil
		},
		shares: func(_ context.Context, _ connectview.Destination, l login) ([]share, error) {
			if l.Password != mac.password || l.User != "hsu_a" {
				return nil, errLogin(l.User, nil)
			}
			return []share{{Name: "home", Open: true}, {Name: "projects b", Open: true}, {Name: "private"}}, nil
		},
		accounts: func(context.Context, string) []account { return nil },
		secret: func(context.Context, string) (string, error) {
			e.asked++
			if len(e.typed) == 0 {
				return "", clierr.ErrCanceled
			}
			next := e.typed[0]
			e.typed = e.typed[1:]
			return next, nil
		},
		readable: func(string) error { return nil },
		join:     func(context.Context) error { e.joined = true; return nil },
	}
	return e
}

func (e *env) stdin(s string) { e.f.IOStreams.In = strings.NewReader(s) }

func TestSetupStatusUninstall(t *testing.T) {
	e := newEnv(t)
	item := e.mount.(*macMounter).item.path
	e.stdin(secret + "\n")
	r, err := e.setup(t.Context(), "nas", []string{"HOME"}, setupOptions{username: "hsu_a", passwordStdin: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.Action != actionInstalled || !r.Autostart || len(r.Folders) != 1 || r.Folders[0] != (FolderReport{"home", "/Volumes/home", true}) {
		t.Fatalf("report = %+v", r)
	}
	for _, path := range []string{e.statePath, item} {
		data, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(data), "P@ss") || strings.Contains(string(data), hex.EncodeToString([]byte(secret))) {
			t.Fatalf("%s: %v\n%s", path, err, data)
		}
	}

	// Again: nothing changes and nothing is asked. A new folder is added without the password.
	before := e.mac.count("security -i")
	if r, err = e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || r.Action != actionUnchanged {
		t.Fatalf("second run: %+v, %v", r, err)
	}
	if r, err = e.setup(t.Context(), "nas", []string{"projects b"}, setupOptions{}); err != nil || r.Action != actionUpdated || len(r.Folders) != 2 {
		t.Fatalf("add a folder: %+v, %v", r, err)
	}
	if e.asked != 0 || e.mac.count("security -i") != before {
		t.Fatal("the stored password was not reused")
	}

	// A lost mount and login item are repaired.
	delete(e.mac.mounts, "home")
	if err := os.Remove(item); err != nil {
		t.Fatal(err)
	}
	if reports, err := e.status(t.Context(), "nas"); err != nil || reports[0].Problem == nil || reports[0].Problem.Code != "smb_not_mounted" {
		t.Fatalf("status: %+v, %v", reports, err)
	}
	if r, err = e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || r.Action != actionUpdated || !fileExists(item) || len(e.mac.mounts) != 2 {
		t.Fatalf("repair: %+v, %v", r, err)
	}

	// A mount that no longer answers is replaced.
	dead := true
	e.readable = func(path string) error {
		if dead && path == "/Volumes/home" {
			return errors.New("device not configured")
		}
		return nil
	}
	mounted := e.mac.mountURL
	e.mount.(*macMounter).mountURL = func(url, account, password string) (string, int) {
		dead = false
		return mounted(url, account, password)
	}
	if r, err = e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || dead || e.mac.count("umount") != 1 {
		t.Fatalf("dead mount: %+v, %v", r, err)
	}

	if r, err = e.uninstall(t.Context(), "nas"); err != nil || r.Action != actionRemoved {
		t.Fatalf("uninstall: %+v, %v", r, err)
	}
	if len(e.mac.mounts) != 0 || len(e.mac.keychain) != 0 || fileExists(item) || fileExists(e.statePath) {
		t.Fatalf("left behind: %v %v", e.mac.mounts, e.mac.keychain)
	}
	if r, err = e.uninstall(t.Context(), "nas"); err != nil || r.Action != actionNone {
		t.Fatalf("second uninstall: %+v, %v", r, err)
	}
}

func TestUninstallKeepsWhatWasThere(t *testing.T) {
	e := newEnv(t)
	e.mac.keychain["hsu_a"] = "old"
	e.mac.mounts["home"] = "/Volumes/home"
	e.stdin(secret)
	if _, err := e.setup(t.Context(), "nas", []string{"home", "projects b"}, setupOptions{username: "hsu_a", passwordStdin: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.uninstall(t.Context(), "nas"); err != nil {
		t.Fatal(err)
	}
	if len(e.mac.mounts) != 1 || e.mac.mounts["home"] == "" || e.mac.keychain["hsu_a"] != secret {
		t.Fatalf("mounts %v, keychain %v", e.mac.mounts, e.mac.keychain)
	}
}

func TestOnceSkipsTheLoginConnection(t *testing.T) {
	e := newEnv(t)
	item := e.mount.(*macMounter).item.path
	for _, once := range []bool{true, false, true} {
		e.stdin(secret)
		r, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true, once: once})
		if err != nil || r.Autostart == once || fileExists(item) == once {
			t.Fatalf("once=%v: %+v, %v", once, r, err)
		}
	}
}

func TestChangedPasswordIsAskedOnce(t *testing.T) {
	e := newEnv(t)
	e.stdin(secret)
	if _, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true}); err != nil {
		t.Fatal(err)
	}
	e.mac.password = "new-secret"
	// Without a terminal it stops with a code instead of waiting.
	if _, err := e.setup(t.Context(), "nas", nil, setupOptions{}); clierr.AsError(err).Code != "smb_login_failed" || e.asked != 0 {
		t.Fatalf("no terminal: %v", err)
	}
	t.Setenv("CI", "")
	e.f.IOStreams.SetTTY(true)
	e.typed = []string{"new-secret"}
	if _, err := e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || e.asked != 1 || e.mac.keychain["hsu_a"] != "new-secret" {
		t.Fatalf("terminal: %v, asked %d", err, e.asked)
	}
}

func TestSetupStopsWithACodeAndTheNextStep(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(*env)
		folders []string
		opts    setupOptions
		code    string
	}{
		{"not joined", func(e *env) { e.joined = false }, nil, setupOptions{}, "not_joined"},
		{"no username", func(*env) {}, nil, setupOptions{}, "username_required"},
		{"no password", func(*env) {}, nil, setupOptions{username: "hsu_a"}, "password_required"},
		{"wrong password", func(e *env) { e.stdin("nope") }, nil, setupOptions{username: "hsu_a", passwordStdin: true}, "smb_login_failed"},
		{"several folders", func(e *env) { e.stdin(secret) }, nil, setupOptions{username: "hsu_a", passwordStdin: true}, "folders_required"},
		{"closed folder", func(e *env) { e.stdin(secret) }, []string{"private"}, setupOptions{username: "hsu_a", passwordStdin: true}, "smb_folder_not_found"},
	} {
		e := newEnv(t)
		tc.change(e)
		_, err := e.setup(t.Context(), "nas", tc.folders, tc.opts)
		if got := clierr.AsError(err); got.Code != tc.code || got.Hint == "" {
			t.Errorf("%s: %+v", tc.name, got)
		}
		if len(e.mac.keychain) != 0 || len(e.mac.mounts) != 0 || fileExists(e.statePath) {
			t.Errorf("%s changed something", tc.name)
		}
	}
	for _, bad := range []setupOptions{{username: `a"b`}, {username: "-x"}, {username: "a/b"}} {
		if _, err := newEnv(t).setup(t.Context(), "nas", nil, bad); clierr.AsError(err).Exit != clierr.ExitUsage {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

func TestPortalAccountOnlyFillsIn(t *testing.T) {
	e := newEnv(t)
	e.accounts = func(_ context.Context, id string) []account {
		if id != machineID {
			t.Fatalf("asked for %q", id)
		}
		return []account{{Service: "smb", Username: "hsu_a", Folders: []accountFolder{{Name: "home"}, {Name: "gone"}}}}
	}
	e.stdin(secret)
	r, err := e.setup(t.Context(), "nas", nil, setupOptions{passwordStdin: true})
	if err != nil || r.Username != "hsu_a" || len(r.Folders) != 1 || r.Folders[0].Name != "home" {
		t.Fatalf("%+v, %v", r, err)
	}
}

func TestInteractiveSetupOffersToJoin(t *testing.T) {
	t.Setenv("CI", "")
	e := newEnv(t)
	e.joined = false
	e.f.IOStreams.SetTTY(true)
	// The prompts read one line each: join, account, folders.
	in, out, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = out.Close() })
	e.f.IOStreams.In, e.f.IOStreams.ErrOut = in, &answering{answers: []string{"y\n", "hsu_a\n", "2, 1\n"}, to: out, after: []string{"(Y/n)", "nas", "*）："}}
	e.typed = []string{"wrong", secret}
	r, err := e.setup(t.Context(), "nas", nil, setupOptions{})
	if err != nil || len(r.Folders) != 2 || r.Folders[0].Name != "projects b" || e.asked != 2 {
		t.Fatalf("%+v, %v, asked %d", r, err, e.asked)
	}
}

// answering types the next answer once its prompt was printed: earlier input is discarded.
type answering struct {
	answers, after []string
	to             *os.File
	seen           string
}

func (a *answering) Write(p []byte) (int, error) {
	a.seen += string(p)
	if len(a.after) > 0 && strings.Contains(a.seen, a.after[0]) {
		answer := a.answers[0]
		a.seen, a.after, a.answers = "", a.after[1:], a.answers[1:]
		time.AfterFunc(50*time.Millisecond, func() { _, _ = a.to.WriteString(answer) })
	}
	return len(p), nil
}

func TestMountAtLoginIsBounded(t *testing.T) {
	e := newEnv(t)
	e.stdin(secret)
	if _, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true}); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(e.statePath)
	if err != nil {
		t.Fatal(err)
	}
	clear(e.mac.mounts)
	waits, up := 0, 3
	dial := e.network.Dial
	e.network.Dial = func(ctx context.Context, address string) (net.Conn, error) {
		if waits < up {
			return nil, errors.New("not yet")
		}
		return dial(ctx, address)
	}
	sleep := func(context.Context, time.Duration) error { waits++; return nil }
	if err := e.mountMissing(t.Context(), sleep); err != nil || waits != 3 || len(e.mac.mounts) != 1 {
		t.Fatalf("waits %d, mounts %v, %v", waits, e.mac.mounts, err)
	}
	if now, _ := os.ReadFile(e.statePath); string(now) != string(saved) {
		t.Fatal("a login that changes nothing must not write")
	}
	// A machine that never answers ends the helper.
	clear(e.mac.mounts)
	waits, up = 0, 1000
	if err := e.mountMissing(t.Context(), sleep); err != nil || waits != len(loginDelays) {
		t.Fatalf("waits %d, %v", waits, err)
	}
	// A refused password is tried once.
	clear(e.mac.mounts)
	waits, up = 0, 0
	e.mac.password = "new-secret"
	if err := e.mountMissing(t.Context(), sleep); err != nil || waits != 0 {
		t.Fatalf("refused password: waits %d, %v", waits, err)
	}
	// Not even by the next runs, until setup stored one that works.
	e.mac.password = secret
	if err := e.mountMissing(t.Context(), sleep); err != nil || len(e.mac.mounts) != 0 {
		t.Fatalf("a refused password was used again: %v, %v", e.mac.mounts, err)
	}
	e.stdin(secret)
	if _, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true}); err != nil {
		t.Fatal(err)
	}
	clear(e.mac.mounts)
	if err := e.mountMissing(t.Context(), sleep); err != nil || len(e.mac.mounts) != 1 {
		t.Fatalf("after setup: %v, %v", e.mac.mounts, err)
	}
}

func TestMountMissingLeavesConnectedFoldersAlone(t *testing.T) {
	e := newEnv(t)
	e.stdin(secret)
	if _, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true}); err != nil {
		t.Fatal(err)
	}
	e.network.Dial = func(context.Context, string) (net.Conn, error) {
		t.Error("the network was used while the folder is connected")
		return nil, errors.New("no")
	}
	if err := e.mountMissing(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
}

// fakeGio is gvfs and the desktop's password store.
type fakeGio struct {
	calls
	mounts  map[string]bool
	secrets map[string]string
}

func (g *fakeGio) run(_ context.Context, c command) (string, string, error) {
	g.add(c)
	switch {
	case c.Args[0] == "info":
		return "type: directory\nlocal path: /run/user/1000/gvfs/" + c.Args[3][strings.LastIndex(c.Args[3], "/")+1:] + "\n", "", nil
	case c.Args[1] == "-l":
		var out strings.Builder
		out.WriteString("Volume(0): Disk\n")
		for url := range g.mounts {
			fmt.Fprintf(&out, "Mount(0): x on y -> %s/\n  Type: GDaemonMount\n", url)
		}
		return out.String(), "", nil
	case c.Args[1] == "-u":
		delete(g.mounts, c.Args[2])
	case c.Stdin != secret+"\n":
		return "", "gio: smb://…: Permission denied", errors.New("exit status 2")
	default:
		g.mounts[c.Args[1]] = true
	}
	return "", "", nil
}

func key(attributes map[string]string) string { return fmt.Sprint(attributes) }

func (g *fakeGio) get(a map[string]string) (string, bool) { s, ok := g.secrets[key(a)]; return s, ok }

func (g *fakeGio) set(_ string, a map[string]string, s string) error {
	g.secrets[key(a)] = s
	return nil
}
func (g *fakeGio) remove(a map[string]string) error { delete(g.secrets, key(a)); return nil }

func TestLinuxDesktop(t *testing.T) {
	e := newEnv(t)
	dir := t.TempDir()
	g := &fakeGio{calls: calls{t: t}, mounts: map[string]bool{}, secrets: map[string]string{}}
	item := desktopAutostart(dir, "/home/a/.local/bin/hsulab", dir)
	e.mount = &gioMounter{run: g.run, secrets: g, item: item, exists: func(string) bool { return true }}
	e.stdin(secret)
	r, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true})
	if err != nil || r.Folders[0].Path != "/run/user/1000/gvfs/home" || !g.mounts["smb://WORKGROUP;hsu_a@"+host+"/home"] {
		t.Fatalf("%+v, %v, %v", r, err, g.mounts)
	}
	if data, _ := os.ReadFile(item.path); !strings.Contains(string(data), `"/home/a/.local/bin/hsulab" connect smb mount`) {
		t.Fatalf("autostart entry:\n%s", data)
	}
	if r, err = e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || r.Action != actionUnchanged {
		t.Fatalf("again: %+v, %v", r, err)
	}
	if _, err := e.uninstall(t.Context(), "nas"); err != nil || len(g.mounts)+len(g.secrets) != 0 || fileExists(item.path) {
		t.Fatalf("uninstall: %v, %v, %v", err, g.mounts, g.secrets)
	}
}

// fakeWindows is Credential Manager and the network drives.
type fakeWindows struct {
	accounts  map[string][2]string
	connected map[byte]drive
	run       bool
}

func (w *fakeWindows) credential(h string) (string, bool) {
	c, ok := w.accounts[h]
	return c[0], ok
}

func (w *fakeWindows) storeCredential(h, account, password string) error {
	w.accounts[h] = [2]string{account, password}
	return nil
}
func (w *fakeWindows) deleteCredential(h string) error { delete(w.accounts, h); return nil }
func (w *fakeWindows) drives() (map[byte]drive, error) { return w.connected, nil }
func (w *fakeWindows) disconnectDrive(l byte) error    { delete(w.connected, l); return nil }
func (w *fakeWindows) connectDrive(l byte, remote string) error {
	server, _, _ := strings.Cut(strings.TrimPrefix(remote, `\\`), `\`)
	if w.accounts[server][1] != secret {
		return winLogonFailure
	}
	w.connected[l] = drive{remote, true}
	return nil
}

func (w *fakeWindows) setRun(on bool) error { w.run = on; return nil }
func (w *fakeWindows) runReady() bool       { return w.run }

func TestWindowsDrives(t *testing.T) {
	e := newEnv(t)
	w := &fakeWindows{accounts: map[string][2]string{}, connected: map[byte]drive{'C': {}, 'Z': {`\\192.0.2.9\x`, true}}}
	e.mount = &winMounter{api: w}
	e.stdin(secret)
	r, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true, once: true})
	if err != nil || r.Folders[0].Path != `Y:\` || w.run {
		t.Fatalf("%+v, %v", r, err)
	}
	if _, err = e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || !w.run {
		t.Fatalf("at sign-in from now on: %v", err)
	}
	if r, err = e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || r.Action != actionUnchanged {
		t.Fatalf("again: %+v, %v", r, err)
	}
	// After sign-in the login connection makes the drive again, on the same letter.
	delete(w.connected, 'Y')
	if err := e.mountMissing(t.Context(), nil); err != nil || !w.connected['Y'].connected {
		t.Fatalf("at sign-in: %v, %v", err, w.connected)
	}
	if _, err := e.uninstall(t.Context(), "nas"); err != nil || len(w.connected) != 2 || len(w.accounts) != 0 || w.run {
		t.Fatalf("uninstall: %v, %v, %v", err, w.connected, w.accounts)
	}
	w.accounts[host] = [2]string{"someone", "x"}
	e.stdin(secret)
	if _, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true}); clierr.AsError(err).Code != "credential_exists" {
		t.Fatalf("another account's password was replaced: %v", err)
	}
}

func TestWindowsVerifiedName(t *testing.T) {
	for _, tc := range []struct{ name, first, later, want string }{
		{"verified", host, host, "nas.hsulab.internal"},
		{"foreign DNS", "192.0.2.1", "192.0.2.1", host},
		{"changed during prompt", host, "192.0.2.1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			w := &fakeWindows{accounts: map[string][2]string{}, connected: map[byte]drive{}}
			e.mount = &winMounter{api: w}
			answer := tc.first
			e.network.Lookup = func(context.Context, string) ([]netip.Addr, error) {
				ip := netip.MustParseAddr(answer)
				answer = tc.later
				return []netip.Addr{ip}, nil
			}
			e.stdin(secret)
			r, err := e.setup(t.Context(), "nas.hsulab.internal", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true})
			if tc.want == "" {
				if err == nil || clierr.AsError(err).Code != "address_changed" || len(w.accounts)+len(w.connected) != 0 {
					t.Fatalf("unexpected setup: %v", err)
				}
				return
			}
			if err != nil || r.Host != tc.want || w.connected['Z'].remote != `\\`+tc.want+`\home` {
				t.Fatalf("mounted %q: %v", r.Host, err)
			}
			answer = host
			again, err := e.setup(t.Context(), "nas", nil, setupOptions{})
			if err != nil || again.Host != tc.want || len(w.accounts) != 1 || len(w.connected) != 1 {
				t.Fatalf("replaced existing drive: %v", err)
			}
		})
	}
}
