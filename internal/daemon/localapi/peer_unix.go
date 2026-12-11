//go:build darwin || linux

package localapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// ListenUnix creates the socket at path (replacing a stale one), mode 0666 so that any account
// can reach it; authorization is the peer-credential check in Accept, not the file mode.
func ListenUnix(path string, allow Allowlist) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		_ = os.Remove(path)
	}
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil { //nolint:gosec // authorization is by peer credentials
		_ = l.Close()
		return nil, err
	}
	return &peerListener{Listener: l, allow: allow}, nil
}

type peerListener struct {
	net.Listener
	allow Allowlist
}

// peerConn remembers the peer uid for the lifetime of the connection.
type peerConn struct {
	net.Conn
	uid   int
	owner bool
}

// peerInfo is the identity verified when the connection was accepted: root is the administrator.
func (c *peerConn) peerInfo() Peer {
	return Peer{UID: c.uid, Administrator: c.uid == 0, Owner: c.owner}
}

// CloseWrite half-closes the connection so the client reads EOF. Embedding net.Conn hides the
// underlying CloseWrite, so without this the half-close of an SSH splice was silently skipped and
// `hsulab connect ssh proxy` (and ssh) waited for a close that never came.
func (c *peerConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := peerUID(c)
		if err != nil || !l.allow.Allows(uid) {
			_ = c.Close()
			continue
		}
		return &peerConn{Conn: c, uid: uid, owner: uid != 0 && uid == l.allow.OwnerUID}, nil
	}
}

// PeerUIDOf returns the uid of a connection accepted by ListenUnix.
func PeerUIDOf(c net.Conn) (int, bool) {
	pc, ok := c.(*peerConn)
	if !ok {
		return 0, false
	}
	return pc.uid, true
}

// peerUID reads the effective uid of the process at the other end of a Unix socket.
func peerUID(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid int
	var cerr error
	err = raw.Control(func(fd uintptr) {
		uid, cerr = credentialUID(int(fd))
	})
	if err != nil {
		return 0, err
	}
	return uid, cerr
}

// credentialUID is SO_PEERCRED on Linux and LOCAL_PEERCRED (getpeereid) on macOS.
func credentialUID(fd int) (int, error) {
	return peerCredential(fd)
}

var _ = syscall.SOL_SOCKET
