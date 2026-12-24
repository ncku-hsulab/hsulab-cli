package smbcmd

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/connectview"
)

// sambaServer is a disposable server, named by HSULAB_TEST_SMB_HOST (port 445), HSULAB_TEST_SMB_USER,
// HSULAB_TEST_SMB_PASSWORD and HSULAB_TEST_SMB_SHARE. Never point it at a real one: the tests mount it here.
func sambaServer(t *testing.T) (string, login, string) {
	t.Helper()
	server := os.Getenv("HSULAB_TEST_SMB_HOST")
	if server == "" {
		t.Skip("set HSULAB_TEST_SMB_HOST to a disposable Samba server")
	}
	return server, login{User: os.Getenv("HSULAB_TEST_SMB_USER"), Password: os.Getenv("HSULAB_TEST_SMB_PASSWORD")}, os.Getenv("HSULAB_TEST_SMB_SHARE")
}

func TestSambaListsShares(t *testing.T) {
	server, l, name := sambaServer(t)
	list, err := listShares(t.Context(), server, l)
	if err != nil || !slices.ContainsFunc(list, func(s share) bool { return s.Name == name && s.Open }) {
		t.Fatalf("%+v, %v", list, err)
	}
	t.Logf("%+v", list)
	wrong := l
	wrong.Password += "x"
	if _, err := listShares(t.Context(), server, wrong); !isLoginError(err) {
		t.Fatalf("wrong password: %v", err)
	}
}

func TestSambaSetupWithTheSystemMounter(t *testing.T) {
	server, l, name := sambaServer(t)
	e := newEnv(t)
	e.mount = sambaMounter(t)
	e.shares, e.readable = listShares, readFolder
	view, err := e.view(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	view.Machines[0].Address = server
	e.view = func(context.Context, string) (connectview.View, error) { return view, nil }
	step := func(want string, folders ...string) Report {
		t.Helper()
		r, err := e.setup(t.Context(), "nas", folders, setupOptions{})
		if err != nil || r.Action != want {
			t.Fatalf("%s: %+v, %v", want, r, err)
		}
		return r
	}
	e.stdin(l.Password)
	r, err := e.setup(t.Context(), "nas", []string{name}, setupOptions{username: l.User, passwordStdin: true})
	if err != nil {
		t.Fatalf("%v (%v)", err, clierr.AsError(err).Err)
	}
	t.Cleanup(func() { _, _ = e.uninstall(context.WithoutCancel(t.Context()), "nas") })
	path := r.Folders[0].Path
	t.Logf("%+v", r)
	if _, err := os.Stat(filepath.Join(path, "hello.txt")); err != nil {
		t.Fatal(err)
	}
	step(actionUnchanged)
	if e.mount.readsBack() { // elsewhere the system reconnects by itself, without the login helper
		st, err := loadState(e.statePath)
		if err != nil {
			t.Fatal(err)
		}
		lost := &entry{Host: server, User: l.User, Folders: st.Entries[0].Folders} // the mounts alone, not the password
		if err := e.mount.disconnect(t.Context(), lost); err != nil {
			t.Fatal(err)
		}
		if err := e.mountAtLogin(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		step(actionUnchanged)
	}
	if _, err = e.uninstall(t.Context(), "nas"); err != nil {
		t.Fatal(err)
	}
	if now, err := e.mount.mounted(t.Context(), &entry{Host: server, User: l.User, Folders: []folder{{Name: name, Path: path}}}); err != nil || len(now) != 0 {
		t.Fatalf("left mounted: %v, %v", now, err)
	}
	if _, ok := e.mount.password(t.Context(), &entry{Host: server, User: l.User, Credential: true}); ok {
		t.Fatal("the password is still stored")
	}
}
