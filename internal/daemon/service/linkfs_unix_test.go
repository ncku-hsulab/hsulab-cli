//go:build unix

package service

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The managed binary stands in for the root-owned one; the link tests run unprivileged, so they call the variant
// without the root-ownership check.
func managedFixture(t *testing.T) (managed, home string) {
	t.Helper()
	root := t.TempDir()
	managed = filepath.Join(root, "libexec", "hsulab")
	if err := os.MkdirAll(filepath.Dir(managed), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managed, []byte("managed"), 0o755); err != nil {
		t.Fatal(err)
	}
	return managed, filepath.Join(root, "home", "owner")
}

func userCopy(t *testing.T, home string) string {
	t.Helper()
	dir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "hsulab")
	if err := os.WriteFile(p, []byte("old install.sh copy"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// The stale install.sh copy becomes a link to the managed binary; a second run changes nothing.
func TestUserCopyBecomesLinkOnce(t *testing.T) {
	managed, home := managedFixture(t)
	copyPath := userCopy(t, home)
	uid := os.Getuid()
	changed, err := linkUserCopy(managed, home, uid)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if got, _ := os.Readlink(copyPath); got != managed {
		t.Fatalf("link target %q, want %q", got, managed)
	}
	if changed, err := linkUserCopy(managed, home, uid); err != nil || changed {
		t.Fatalf("second run changed=%v err=%v", changed, err)
	}
}

// A copy the owner does not own is not touched.
func TestUserCopyOwnedByAnotherAccountIsLeftAlone(t *testing.T) {
	managed, home := managedFixture(t)
	copyPath := userCopy(t, home)
	_, err := linkUserCopy(managed, home, os.Getuid()+1)
	if err == nil {
		t.Fatal("expected refusal for a different owner")
	}
	if info, _ := os.Lstat(copyPath); info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("file replaced although the owner does not match")
	}
}

// A user who swaps .local for a link to another directory must not redirect the write: the root process refuses the
// link and writes nothing there.
func TestSymlinkedDirectoryIsNotFollowed(t *testing.T) {
	managed, home := managedFixture(t)
	elsewhere := t.TempDir()
	victim := filepath.Join(elsewhere, "bin")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(home, ".local")); err != nil {
		t.Fatal(err)
	}
	if _, err := linkUserCopy(managed, home, os.Getuid()); err == nil {
		t.Fatal("a symbolic link in the home path was followed")
	}
	if _, err := os.Lstat(filepath.Join(victim, "hsulab")); !os.IsNotExist(err) {
		t.Fatal("wrote through the symbolic link")
	}
}

// Without an install.sh copy there is nothing to replace.
func TestNoUserCopyNoChange(t *testing.T) {
	managed, home := managedFixture(t)
	if changed, err := linkUserCopy(managed, home, os.Getuid()); err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
}

// A link to something other than the managed binary is left as it is.
func TestForeignLinkIsLeftAlone(t *testing.T) {
	managed, home := managedFixture(t)
	copyPath := filepath.Join(home, ".local", "bin", "hsulab")
	if err := os.MkdirAll(filepath.Dir(copyPath), 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.Symlink(other, copyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := linkUserCopy(managed, home, os.Getuid()); !errors.Is(err, ErrForeign) {
		t.Fatalf("err = %v, want ErrForeign", err)
	}
}

// The command on PATH: created once, replaced never when a foreign file holds the name, removed by uninstall only when
// it still points at the managed binary.
func TestCommandLinkLifecycle(t *testing.T) {
	root := t.TempDir()
	l := LayoutFor("linux", root)
	if err := os.MkdirAll(filepath.Dir(l.BinaryPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.BinaryPath, []byte("managed"), 0o755); err != nil {
		t.Fatal(err)
	}
	changed, err := EnsureCommandLink(l)
	if err != nil || !changed {
		t.Fatalf("create: changed=%v err=%v", changed, err)
	}
	if got, _ := os.Readlink(l.CommandLinkPath); got != l.BinaryPath {
		t.Fatalf("link target %q", got)
	}
	if changed, err := EnsureCommandLink(l); err != nil || changed {
		t.Fatalf("second run: changed=%v err=%v", changed, err)
	}

	// Something else owns the name now: it stays.
	if err := os.Remove(l.CommandLinkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.CommandLinkPath, []byte("someone else"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureCommandLink(l); !errors.Is(err, ErrForeign) {
		t.Fatalf("foreign file: err=%v", err)
	}
	if got, _ := os.ReadFile(l.CommandLinkPath); string(got) != "someone else" {
		t.Fatal("foreign file replaced")
	}
}

// The public entry point refuses a managed binary that another account could rewrite (unless run as root, where the
// file is root-owned by construction in the real install).
func TestManagedBinaryMustBeRootOwned(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root: the fixture is root-owned")
	}
	managed, home := managedFixture(t)
	if _, err := LinkUserCopy(managed, home, os.Getuid()); err == nil {
		t.Fatal("a managed binary owned by this user was accepted")
	}
}

func TestRemoveUserLinkPreservesForeignNames(t *testing.T) {
	managed, home := managedFixture(t)
	name := userCopy(t, home)
	uid := os.Getuid()
	if err := RemoveUserLink(managed, home, uid); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(name); err != nil || string(b) != "old install.sh copy" {
		t.Fatalf("foreign file changed: %q, %v", b, err)
	}
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(managed+".other", name); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUserLink(managed, home, uid); err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(name); err != nil || target != managed+".other" {
		t.Fatalf("foreign link changed: %q, %v", target, err)
	}
}

func TestRemoveUserLinkRejectsRedirectedDirectory(t *testing.T) {
	managed, home := managedFixture(t)
	name := userCopy(t, home)
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(managed, name); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUserLink(managed, home, os.Getuid()+1); err == nil {
		t.Fatal("accepted another owner's directory")
	}
	dir := filepath.Join(home, ".local")
	if err := os.Rename(dir, dir+"-moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir+"-moved", dir); err != nil {
		t.Fatal(err)
	}
	if err := RemoveUserLink(managed, home, os.Getuid()); err == nil {
		t.Fatal("accepted a symlinked directory")
	}
	if target, err := os.Readlink(name); err != nil || target != managed {
		t.Fatalf("link changed: %q, %v", target, err)
	}
}

func TestManagedExecutableOwnership(t *testing.T) {
	// A system executable is a real root-owned fixture even for non-root CI.
	// Some distributions expose ls as a symlink to a multi-call binary.
	exe, err := filepath.EvalSymlinks("/bin/ls")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkManaged(exe); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("/bin/ls", p); err != nil {
		t.Fatal(err)
	}
	if checkManaged(p) == nil {
		t.Fatal("accepted a replaceable link")
	}
}
