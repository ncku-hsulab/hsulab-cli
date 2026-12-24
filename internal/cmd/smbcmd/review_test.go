package smbcmd

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/connectview"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// flush writes the mount table after a test changed it by hand.
func (l *fakeLinux) flush(t *testing.T) {
	t.Helper()
	if _, _, err := l.run(t.Context(), command{Name: "umount", Args: []string{"-"}}); err != nil {
		t.Fatal(err)
	}
}

// hsulabd's sshd helper runs as nobody and reads files in /etc/hsulab.
func TestSharedDirectoryStaysOpen(t *testing.T) {
	for name, prepare := range map[string]func(l *fakeLinux) error{
		"created":        func(*fakeLinux) error { return nil },
		"left closed":    func(l *fakeLinux) error { return os.Mkdir(l.path("etc"), 0o700) },
		"already usable": func(l *fakeLinux) error { return os.Mkdir(l.path("etc"), 0o755) },
	} {
		l := newFakeLinux(t)
		if err := prepare(l); err != nil {
			t.Fatal(err)
		}
		if _, err := l.step(true).do(t.Context(), request()); err != nil {
			t.Fatal(err)
		}
		for dir, want := range map[string]os.FileMode{"etc": 0o755, "etc/smb": 0o700} {
			if info, err := os.Stat(l.path(dir)); err != nil || info.Mode().Perm() != want {
				t.Errorf("%s: %s is %v, want %o (%v)", name, dir, info.Mode().Perm(), want, err)
			}
		}
	}
}

func TestFstabSeparatedByTabs(t *testing.T) {
	l := newFakeLinux(t)
	line := "//10.0.0.9/data\t" + l.path("mnt/nas") + "\tcifs\tnoauto\t0\t0\n"
	write(t, l.path("fstab"), "# "+l.path("mnt/nas-alice")+" is free\n"+line)
	if err := os.MkdirAll(l.path("mnt/nas"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := l.step(true).do(t.Context(), request())
	if err != nil || res.Paths["home"] != l.path("mnt/nas-alice/home") {
		t.Fatalf("%v, %v", res.Paths, err)
	}
}

func TestRemoveKeepsADirectorySetupDidNotMake(t *testing.T) {
	e, l := linuxEnv(t)
	if err := os.MkdirAll(l.path("mnt/nas"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.stdin(secret)
	if _, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.uninstall(t.Context(), "nas"); err != nil {
		t.Fatal(err)
	}
	if !fileExists(l.path("mnt/nas")) || fileExists(l.path("mnt/nas/home")) {
		t.Fatal("uninstall must remove its own directories only")
	}
}

func TestFstabChangedDuringAMount(t *testing.T) {
	l := newFakeLinux(t)
	write(t, l.path("fstab"), oldFstab+"\n")
	step := l.step(true)
	run := step.run
	step.run = func(ctx context.Context, c command) (string, string, error) {
		if c.Name == "mount" || c.Name == "umount" {
			now := read(t, l.path("fstab"))
			if !strings.Contains(now, "added-"+c.Name) {
				write(t, l.path("fstab"), now+"added-"+c.Name+" /srv/x ext4 defaults 0 0\n")
			}
		}
		return run(ctx, c)
	}
	res, err := step.do(t.Context(), request())
	if err != nil {
		t.Fatal(err)
	}
	now := read(t, l.path("fstab"))
	if !strings.Contains(now, "added-mount") || !strings.Contains(now, fstabBegin(request())) || !strings.Contains(read(t, l.path("fstab")+backupSuffix), "added-mount") {
		t.Fatalf("apply:\n%s", now)
	}
	// The folders are open when they are removed.
	for name, path := range res.Paths {
		l.mounts[path+" "] = "//" + host + "/" + fstabEscape(name) + " " + fstabEscape(path) + " cifs rw,uid=1000 0 0"
	}
	l.flush(t)
	remove := request()
	remove.Action, remove.Paths = "remove", []string{res.Paths["home"]}
	if _, err := step.do(t.Context(), remove); err != nil {
		t.Fatal(err)
	}
	if now := read(t, l.path("fstab")); !strings.Contains(now, "added-umount") || strings.Contains(now, "hsulab") {
		t.Fatalf("remove:\n%s", now)
	}
}

func TestOneMissingFolderDoesNotBlockTheOthers(t *testing.T) {
	e, l := linuxEnv(t)
	l.broken = "typo"
	e.stdin(secret)
	if _, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.setup(t.Context(), "nas", []string{"typo"}, setupOptions{}); clierr.AsError(err).Code != "smb_folder_not_found" {
		t.Fatalf("typo: %v", err)
	}
	if r, err := e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || r.Action != actionUnchanged || len(r.Folders) != 1 {
		t.Fatalf("after a typo: %+v, %v", r, err)
	}
	// A right and a wrong name together: the right one is connected.
	if _, err := e.setup(t.Context(), "nas", []string{"typo", "projects b"}, setupOptions{}); clierr.AsError(err).Code != "smb_folder_not_found" {
		t.Fatalf("both: %v", err)
	}
	r, err := e.setup(t.Context(), "nas", nil, setupOptions{})
	if err != nil || r.Action != actionUnchanged || len(r.Folders) != 2 || strings.Contains(read(t, l.path("fstab")), "typo") {
		t.Fatalf("after both: %+v, %v", r, err)
	}
	// A folder the server no longer has leaves the setup; the other stays.
	l.broken = "home"
	clear(l.mounts)
	l.flush(t)
	if r, err := e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || len(r.Folders) != 1 || r.Folders[0].Name != "projects b" {
		t.Fatalf("removed on the server: %+v, %v", r, err)
	}
	if asked := e.asked; asked != 0 {
		t.Fatalf("asked for the password %d times", asked)
	}
}

func TestAnotherAccountIsCheckedBeforeTheOldSetupGoes(t *testing.T) {
	e := newEnv(t)
	e.stdin(secret)
	if _, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true}); err != nil {
		t.Fatal(err)
	}
	e.stdin(secret)
	if _, err := e.setup(t.Context(), "nas", nil, setupOptions{username: "hsu_typo", passwordStdin: true}); !isLoginError(err) {
		t.Fatalf("typo: %v", err)
	}
	if r, err := e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || r.Action != actionUnchanged || r.Username != "hsu_a" {
		t.Fatalf("the working setup is gone: %+v, %v", r, err)
	}
}

// Something answers at the machine's address in every case. It must never see a sign-in.
func TestNoPasswordBeforeTheMachineIsProved(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*env)
		code   string // what status says
	}{
		"hsulabd is down":         {func(e *env) { e.onMesh = false }, "no_system_network"},
		"not joined":              {func(e *env) { e.joined = false }, "not_joined"},
		"another network answers": {func(e *env) { e.source = "192.168.1.5" }, "port_not_shared"},
		"address given to others": {func(e *env) { e.address = "10.77.0.9" }, "address_changed"},
		"Connect does not answer": {func(e *env) {
			e.view = func(context.Context, string) (connectview.View, error) {
				return connectview.View{}, &clierr.Error{Code: "network_error", Message: "x"}
			}
		}, "network_error"},
		"machine removed": {func(e *env) {
			e.view = func(context.Context, string) (connectview.View, error) {
				return connectview.View{Machines: []connectview.Machine{{ID: selfID, Name: "nas", Address: host}}}, nil
			}
		}, "machine_not_found"},
	} {
		e := newEnv(t)
		e.stdin(secret)
		if _, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true}); err != nil {
			t.Fatal(err)
		}
		clear(e.mac.mounts)
		used := func(string) {}
		mountURL, shares := e.mac.mountURL, e.shares
		e.mount.(*macMounter).mountURL = func(url, account, password string) (string, int) {
			used("mount " + url)
			return mountURL(url, account, password)
		}
		e.shares = func(ctx context.Context, to connectview.Destination, l login) ([]share, error) {
			used("sign-in to " + to.IP)
			return shares(ctx, to, l)
		}
		used = func(what string) { t.Errorf("%s: %s", name, what) }
		tc.change(e)
		waits := 0
		if err := e.mountAtLogin(t.Context(), func(context.Context, time.Duration) error { waits++; return nil }); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		want := len(loginDelays)
		if tc.code == "machine_not_found" {
			want = 0 // nothing to wait for
		}
		if waits != want {
			t.Errorf("%s: waited %d times, want %d", name, waits, want)
		}
		reports, err := e.status(t.Context(), "")
		if err != nil || reports[0].Problem == nil || reports[0].Problem.Code != tc.code {
			t.Errorf("%s: status %+v, %v", name, reports, err)
		}
		if tc.code != "address_changed" && tc.code != "machine_not_found" {
			e.stdin(secret)
			if _, err := e.setup(t.Context(), "nas", nil, setupOptions{passwordStdin: true}); clierr.AsError(err).Code != tc.code {
				t.Errorf("%s: setup %v", name, err)
			}
			previous := newDeps
			newDeps = func(*cmdutil.Factory) (*deps, error) { return e.deps, nil }
			if _, err := Open(t.Context(), e.f, machineID); clierr.AsError(err).Code != tc.code {
				t.Errorf("%s: open %v", name, err)
			}
			newDeps = previous
		}
	}
}

func TestNewOwnAddressReachesFstab(t *testing.T) {
	e, l := linuxEnv(t)
	e.stdin(secret)
	if _, err := e.setup(t.Context(), "nas", []string{"home"}, setupOptions{username: "hsu_a", passwordStdin: true}); err != nil {
		t.Fatal(err)
	}
	st, err := loadState(e.statePath)
	if err != nil {
		t.Fatal(err)
	}
	st.Entries[0].Source = "10.77.0.200"
	if err := st.save(); err != nil {
		t.Fatal(err)
	}
	write(t, l.path("fstab"), strings.ReplaceAll(read(t, l.path("fstab")), "srcaddr="+selfSource, "srcaddr=10.77.0.200"))
	if r, err := e.setup(t.Context(), "nas", nil, setupOptions{}); err != nil || r.Action != actionUpdated {
		t.Fatalf("%+v, %v", r, err)
	}
	if now := read(t, l.path("fstab")); !strings.Contains(now, "srcaddr="+selfSource+",") || strings.Contains(now, "10.77.0.200") {
		t.Fatalf("fstab:\n%s", now)
	}
}
