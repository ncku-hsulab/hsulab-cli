//go:build unix

package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// ErrForeign means the name already holds something hsulab did not put there: a regular file it may not replace, or a
// link to another target. Callers leave such a name alone and say so.
var ErrForeign = errors.New("name is taken by something hsulab did not install")

// openChain opens the absolute directory dir one component at a time, relative to the previous descriptor. Components
// before protectFrom are system-owned path (for example /var, a link on macOS) and are followed as usual. From
// protectFrom on each component is opened without following links and, when uid >= 0, must be owned by uid. Walking
// with descriptors means a directory swapped for a link after the check cannot redirect the later writes: they go to
// the directory that was opened and checked.
func openChain(dir string, protectFrom, uid int) (int, error) {
	if !filepath.IsAbs(dir) {
		return -1, fmt.Errorf("%s is not an absolute path", dir)
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	comps := strings.Split(strings.Trim(filepath.Clean(dir), "/"), "/")
	for i, name := range comps {
		if name == "" {
			continue
		}
		flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC
		if i >= protectFrom {
			flags |= unix.O_NOFOLLOW
		}
		next, err := unix.Openat(fd, name, flags, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, fmt.Errorf("open %s: %w", name, err)
		}
		fd = next
		if uid >= 0 && i >= protectFrom {
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				_ = unix.Close(fd)
				return -1, err
			}
			if int(st.Uid) != uid {
				_ = unix.Close(fd)
				return -1, fmt.Errorf("%s is not owned by uid %d", dir, uid)
			}
		}
	}
	return fd, nil
}

// replaceWithLink makes name in directory dirFD a symbolic link to target. Nothing is created when it already is.
// A regular file is replaced only when replaceFile is set and it belongs to uid (uid < 0: any owner). Any other
// existing name yields ErrForeign. The link is created under a temporary name and renamed over the old entry, so the
// name is never missing.
func replaceWithLink(dirFD int, name, target string, replaceFile bool, uid int) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	switch {
	case errors.Is(err, unix.ENOENT):
	case err != nil:
		return false, err
	case st.Mode&unix.S_IFMT == unix.S_IFLNK:
		buf := make([]byte, 4096)
		n, err := unix.Readlinkat(dirFD, name, buf)
		if err != nil {
			return false, err
		}
		if string(buf[:n]) == target {
			return false, nil
		}
		return false, ErrForeign
	case st.Mode&unix.S_IFMT == unix.S_IFREG && replaceFile && (uid < 0 || int(st.Uid) == uid):
	default:
		return false, ErrForeign
	}
	tmp := fmt.Sprintf(".hsulab-link-%d", os.Getpid())
	_ = unix.Unlinkat(dirFD, tmp, 0)
	if err := unix.Symlinkat(target, dirFD, tmp); err != nil {
		return false, err
	}
	if err := unix.Renameat(dirFD, tmp, dirFD, name); err != nil {
		_ = unix.Unlinkat(dirFD, tmp, 0)
		return false, err
	}
	return true, nil
}

// EnsureCommandLink makes CommandLinkPath (/usr/local/bin/hsulab) a link to the managed binary, so the command on the
// default PATH is the daemon's own copy. It reports whether it changed anything.
func EnsureCommandLink(l Layout) (bool, error) {
	if l.CommandLinkPath == "" {
		return false, nil
	}
	dir := filepath.Dir(l.CommandLinkPath)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // a system bin directory is world-readable
		return false, err
	}
	// /usr/local is system path (followed); bin, the link's own directory, is not.
	fd, err := openChain(dir, len(strings.Split(strings.Trim(dir, "/"), "/"))-1, -1)
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	return replaceWithLink(fd, filepath.Base(l.CommandLinkPath), l.BinaryPath, false, -1)
}

// LinkUserCopy replaces the per-user copy that install.sh writes at home/.local/bin/hsulab with a link to the managed
// binary, so a user's PATH (often ~/.local/bin first) runs the daemon's version. It runs as root, so it only touches
// the exact file install.sh creates: a regular file owned by uid, reached through directories owned by uid that are
// not links. Anything else is left alone. The managed binary must be root-owned and not writable by others.
func LinkUserCopy(managed, home string, uid int) (bool, error) {
	if err := checkManaged(managed); err != nil {
		return false, err
	}
	return linkUserCopy(managed, home, uid)
}

// linkUserCopy is LinkUserCopy without the root-ownership check of the managed binary (tests run unprivileged).
func linkUserCopy(managed, home string, uid int) (bool, error) {
	if uid <= 0 || !filepath.IsAbs(home) || filepath.Clean(home) == "/" {
		return false, nil
	}
	fd, err := openUserBin(home, uid)
	if isENOENT(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	return replaceWithLink(fd, "hsulab", managed, true, uid)
}

func openUserBin(home string, uid int) (int, error) {
	dir := filepath.Join(home, ".local", "bin")
	homeDepth := len(strings.Split(strings.Trim(filepath.Clean(home), "/"), "/"))
	// The home directory itself and everything under it must be the owner's and must not be links.
	return openChain(dir, homeDepth-1, uid)
}

// RemoveUserLink removes only the owner's direct link to the managed binary.
func RemoveUserLink(managed, home string, uid int) error {
	if uid <= 0 || !filepath.IsAbs(home) || filepath.Clean(home) == "/" {
		return nil
	}
	fd, err := openUserBin(home, uid)
	if isENOENT(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return removeLinkAt(fd, "hsulab", managed)
}

func removeCommandLink(l Layout) error {
	if l.CommandLinkPath == "" {
		return nil
	}
	dir := filepath.Dir(l.CommandLinkPath)
	fd, err := openChain(dir, len(strings.Split(strings.Trim(dir, "/"), "/"))-1, -1)
	if isENOENT(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return removeLinkAt(fd, filepath.Base(l.CommandLinkPath), l.BinaryPath)
}

func removeLinkAt(fd int, name, managed string) error {
	// One extra byte distinguishes a longer foreign target with the same prefix.
	buf := make([]byte, len(managed)+1)
	n, err := unix.Readlinkat(fd, name, buf)
	if isENOENT(err) || errors.Is(err, unix.EINVAL) {
		return nil // absent or not a symbolic link
	}
	if err != nil {
		return err
	}
	if string(buf[:n]) != managed {
		return nil
	}
	err = unix.Unlinkat(fd, name, 0)
	if isENOENT(err) {
		return nil
	}
	return err
}

// checkManaged requires the managed binary to be a root-owned executable that no other account can rewrite.
func checkManaged(managed string) error {
	var st unix.Stat_t
	err := unix.Lstat(managed, &st)
	if err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0o022 != 0 || st.Mode&0o100 == 0 {
		return fmt.Errorf("%s is not a root-owned binary that others cannot write", managed)
	}
	return nil
}

func isENOENT(err error) bool { return errors.Is(err, unix.ENOENT) }
