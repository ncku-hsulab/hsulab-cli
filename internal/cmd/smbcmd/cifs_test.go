package smbcmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// fakeLinux is a Linux computer in a temporary directory: mount, umount and systemd change its mount table.
type fakeLinux struct {
	calls
	dir      string
	mounts   map[string]string // path -> line
	password string
	broken   string // a share the server does not have
	steps    int
}

func newFakeLinux(t *testing.T) *fakeLinux {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fstab holds POSIX paths and modes, which a Windows temporary directory has not")
	}
	return &fakeLinux{calls: calls{t: t}, dir: t.TempDir(), mounts: map[string]string{}, password: secret}
}

func (l *fakeLinux) path(name string) string { return filepath.Join(l.dir, name) }

func (l *fakeLinux) step(systemd bool) rootStep {
	return rootStep{run: l.run, fstab: l.path("fstab"), credentials: l.path("etc/smb"), mountRoot: l.path("mnt"), mounts: l.path("mounts"), lock: l.path("lock"), systemd: systemd}
}

func (l *fakeLinux) run(_ context.Context, c command) (string, string, error) {
	l.add(c)
	defer func() {
		var text strings.Builder
		for _, line := range l.mounts {
			text.WriteString(line + "\n")
		}
		if err := os.WriteFile(l.path("mounts"), []byte(text.String()), 0o600); err != nil {
			l.t.Fatal(err)
		}
	}()
	unitPath := func(unit string) string { return strings.TrimSuffix(unit, ".automount") }
	switch c.Name {
	case "mount":
		options := c.Args[len(c.Args)-1]
		file, _, _ := strings.Cut(strings.TrimPrefix(options, "credentials="), ",")
		data, _ := os.ReadFile(file)
		if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
			l.t.Fatalf("credentials file: %v", err)
		}
		if !strings.Contains(string(data), "password="+l.password+"\n") {
			return "", "mount error(13): Permission denied\nRefer to the mount.cifs(8) manual page", errors.New("exit status 32")
		}
		if l.broken != "" && strings.HasSuffix(c.Args[2], "/"+l.broken) {
			return "", "mount error(2): No such file or directory", errors.New("exit status 32")
		}
		l.mounts[c.Args[3]] = fstabEscape(c.Args[2]) + " " + fstabEscape(c.Args[3]) + " cifs rw," + options + " 0 0"
	case "umount":
		delete(l.mounts, c.Args[0])
	case "systemd-escape":
		return c.Args[2] + ".automount\n", "", nil
	case "systemctl":
		switch c.Args[0] {
		case "start":
			if _, busy := l.mounts[unitPath(c.Args[1])]; busy {
				return "", "already a mount point", errors.New("exit status 1")
			}
			l.mounts[unitPath(c.Args[1])] = "systemd-1 " + fstabEscape(unitPath(c.Args[1])) + " autofs rw 0 0"
		case "stop":
			if strings.Contains(l.mounts[unitPath(c.Args[1])], " autofs ") {
				delete(l.mounts, unitPath(c.Args[1]))
			}
		}
	default:
		l.t.Fatalf("unexpected command %+v", c)
	}
	return "", "", nil
}

const oldFstab = "UUID=1 / ext4 defaults 0 1\n# my note\n//old/share /srv/old cifs guest 0 0" // no final newline

func request() rootRequest {
	return rootRequest{Action: "apply", MachineID: machineID, Machine: "nas", Host: host, Source: selfSource, User: "hsu_a", Password: secret, Folders: []string{"home", "projects b"}, Autostart: true, UID: 1000, GID: 1000, Account: "alice"}
}

func TestEditFstabOwnsOnlyItsBlock(t *testing.T) {
	r := request()
	one, err := editFstab([]byte(oldFstab), r, []string{"a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	if want := oldFstab + "\n" + fstabBegin(r) + "\na\nb\n" + fstabEnd(r) + "\n"; string(one) != want {
		t.Fatalf("add:\n%s", one)
	}
	two, err := editFstab(append(one, "tail\n"...), r, []string{"c"})
	if err != nil || string(two) != oldFstab+"\n"+fstabBegin(r)+"\nc\n"+fstabEnd(r)+"\ntail\n" {
		t.Fatalf("replace: %v\n%s", err, two)
	}
	gone, err := editFstab(two, r, nil)
	if err != nil || string(gone) != oldFstab+"\ntail\n" {
		t.Fatalf("remove: %v\n%s", err, gone)
	}
	if same, err := editFstab(gone, r, nil); err != nil || string(same) != string(gone) {
		t.Fatalf("remove twice: %v", err)
	}
	if _, err := editFstab([]byte(fstabBegin(r)+"\na\n"), r, nil); clierr.AsError(err).Code != "fstab_block_broken" {
		t.Fatalf("a block without its end: %v", err)
	}
	other := r
	other.UID = 1001
	if both, err := editFstab(one, other, []string{"d"}); err != nil || !strings.Contains(string(both), string(one)) {
		t.Fatalf("another person's block: %v\n%s", err, both)
	}
}

func TestRootStepRefusesOddRequests(t *testing.T) {
	for name, change := range map[string]func(*rootRequest){
		"machine":  func(r *rootRequest) { r.Machine = "../etc" },
		"id":       func(r *rootRequest) { r.MachineID = "x/../y" },
		"host":     func(r *rootRequest) { r.Host = "evil.example" },
		"name":     func(r *rootRequest) { r.Host = "nas.hsulab.internal" },
		"source":   func(r *rootRequest) { r.Source = "" },
		"folder":   func(r *rootRequest) { r.Folders = []string{".."} },
		"user":     func(r *rootRequest) { r.User = "a\npassword=b" },
		"password": func(r *rootRequest) { r.Password = "a\ndomain=b" },
		"account":  func(r *rootRequest) { r.Account = "../x" },
	} {
		l := newFakeLinux(t)
		r := request()
		change(&r)
		if _, err := l.step(true).do(t.Context(), r); err == nil || len(l.list) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRootStepAppliesAndRemoves(t *testing.T) {
	for _, systemd := range []bool{true, false} {
		l := newFakeLinux(t)
		if err := os.WriteFile(l.path("fstab"), []byte(oldFstab), 0o644); err != nil {
			t.Fatal(err)
		}
		step := l.step(systemd)
		res, err := step.do(t.Context(), request())
		if err != nil {
			t.Fatal(err)
		}
		home := l.path("mnt/nas/home")
		if res.Paths["home"] != home || len(l.mounts) != 2 {
			t.Fatalf("paths %v, mounts %v", res.Paths, l.mounts)
		}
		data, _ := os.ReadFile(l.path("fstab"))
		for _, want := range []string{oldFstab, "//" + host + "/projects\\040b " + l.path("mnt/nas") + "/projects\\040b cifs credentials=", "nofail,_netdev", "file_mode=0600", "vers=default", "sec=ntlmsspi,srcaddr=" + selfSource} {
			if !strings.Contains(string(data), want) {
				t.Errorf("fstab lacks %q:\n%s", want, data)
			}
		}
		if strings.Contains(string(data), "noauto,x-systemd.automount") != systemd || strings.Contains(string(data), "P@ss") {
			t.Errorf("systemd=%v:\n%s", systemd, data)
		}
		if backup, _ := os.ReadFile(l.path("fstab") + backupSuffix); string(backup) != oldFstab {
			t.Errorf("backup:\n%s", backup)
		}

		// The same request without the password keeps the mounts and the file.
		again := request()
		again.Password = ""
		mounts := l.count("mount -t")
		if _, err := step.do(t.Context(), again); err != nil || l.count("mount -t") != mounts {
			t.Fatalf("again: %v", err)
		}
		if now, _ := os.ReadFile(l.path("fstab")); string(now) != string(data) {
			t.Fatalf("fstab changed:\n%s", now)
		}

		remove := request()
		remove.Action, remove.Password = "remove", ""
		remove.Paths = []string{home, res.Paths["projects b"], "/etc", l.path("mnt/other/home")}
		remove.Made = append([]string{l.path("other")}, res.Made...)
		if err := os.Mkdir(l.path("other"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := step.do(t.Context(), remove); err != nil {
			t.Fatal(err)
		}
		if now, _ := os.ReadFile(l.path("fstab")); string(now) != oldFstab+"\n" {
			t.Errorf("fstab after remove:\n%s", now)
		}
		for _, name := range []string{"mnt/nas", "etc/smb", "fstab" + backupSuffix} {
			if fileExists(l.path(name)) {
				t.Errorf("%s left behind", name)
			}
		}
		if !fileExists(l.path("other")) {
			t.Error("removed a directory that is not below /mnt/<machine>")
		}
		if len(l.mounts) != 0 {
			t.Errorf("mounts left: %v", l.mounts)
		}
	}
}

func TestRootStepFailureLeavesNothing(t *testing.T) {
	l := newFakeLinux(t)
	r := request()
	r.Password = "new-secret"
	if _, err := l.step(true).do(t.Context(), r); !isLoginError(err) {
		t.Fatalf("wrong password: %v", err)
	}
	l.broken = "home"
	r = request()
	r.Folders = []string{"home"}
	if _, err := l.step(true).do(t.Context(), r); clierr.AsError(err).Code != "smb_folder_not_found" {
		t.Fatalf("missing folder: %v", err)
	}
	for _, name := range []string{"fstab", "etc/smb/" + request().key(), "mnt/nas"} {
		if fileExists(l.path(name)) {
			t.Errorf("%s left behind", name)
		}
	}
}

func TestMountDirectoryOfSomeoneElse(t *testing.T) {
	l := newFakeLinux(t)
	if err := os.MkdirAll(l.path("mnt/nas/home/files"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := l.step(true).do(t.Context(), request())
	if err != nil || res.Paths["home"] != l.path("mnt/nas-alice/home") {
		t.Fatalf("%v, %v", res.Paths, err)
	}
}

// linuxEnv is setup on a Linux server whose root step runs in a temporary directory.
func linuxEnv(t *testing.T) (*env, *fakeLinux) {
	t.Helper()
	e := newEnv(t)
	l := newFakeLinux(t)
	step := l.step(true)
	e.mount = &cifsMounter{
		root: func(ctx context.Context, r rootRequest) (rootResult, error) {
			l.steps++
			res, err := step.do(ctx, r)
			if err != nil {
				res = res.with(err)
			}
			return res, res.err() // as it comes back through sudo
		},
		find: func(string) bool { return true }, mounts: step.mounts, fstab: step.fstab, uid: 1000, gid: 1000, user: "alice",
	}
	if err := os.WriteFile(step.fstab, []byte(oldFstab), 0o644); err != nil {
		t.Fatal(err)
	}
	return e, l
}

func TestLinuxServerSetup(t *testing.T) {
	e, l := linuxEnv(t)
	step := l.step(true)
	e.stdin(secret)
	r, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true})
	if err != nil || r.Folders[0].Path != l.path("mnt/nas/home") || !r.Folders[0].Mounted {
		t.Fatalf("%+v, %v", r, err)
	}
	if r, err = e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || r.Action != actionUnchanged || l.steps != 1 {
		t.Fatalf("again: %+v, %v, %d root steps", r, err, l.steps)
	}
	// Adding a folder needs root, not the password.
	if r, err = e.setup(t.Context(), "nas", []string{"projects b"}, setupOptions{}); err != nil || len(r.Folders) != 2 || e.asked != 0 {
		t.Fatalf("add: %+v, %v", r, err)
	}
	// --once ends the login connection and keeps the folders for now.
	if r, err = e.setup(t.Context(), "nas", nil, setupOptions{once: true}); err != nil || r.Autostart || !r.Folders[0].Mounted {
		t.Fatalf("once: %+v, %v", r, err)
	}
	if data, _ := os.ReadFile(step.fstab); strings.Contains(string(data), "hsulab") || fileExists(step.credentials) {
		t.Fatalf("once left:\n%s", data)
	}
	if _, err := e.uninstall(t.Context(), "nas"); err != nil || len(l.mounts) != 0 || fileExists(l.path("mnt/nas")) {
		t.Fatalf("uninstall: %v, %v", err, l.mounts)
	}
}

func TestMissingCIFSUtilsNamesThePackageCommand(t *testing.T) {
	file := filepath.Join(t.TempDir(), "os-release")
	for text, want := range map[string]string{
		"ID=ubuntu\nID_LIKE=debian\n":                    "sudo apt install cifs-utils",
		"ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n": "sudo dnf install cifs-utils",
		"ID=alpine\n": "sudo apk add cifs-utils",
	} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		c := &cifsMounter{find: func(string) bool { return false }, osFile: file}
		if e := clierr.AsError(c.preflight(t.Context())); e.Code != "cifs_utils_missing" || !strings.Contains(e.Hint, want) {
			t.Errorf("%q: %+v", text, e)
		}
	}
}
