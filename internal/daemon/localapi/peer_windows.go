//go:build windows

package localapi

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

// pipeListener records the identity of each accepted pipe connection. The pipe's security descriptor already
// admits only the owner and Administrators; this records which of the two the client is, so the API can tell an
// elevated administrator from the owner's ordinary token.
type pipeListener struct {
	net.Listener
}

// pipeConn carries the verified identity of the client on the connection.
type pipeConn struct {
	net.Conn
	peer Peer
}

func (c *pipeConn) peerInfo() Peer { return c.peer }

// CloseWrite half-closes the pipe when the transport supports it, so a splice sees EOF; otherwise it closes.
func (c *pipeConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

// Accept never closes a connection over its identity. The pipe ACL already decides who may connect; if the
// identity cannot be read, the connection stays open with no administrator standing, so machine-authority calls
// are refused and everything else works as before.
func (l pipeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	p, _ := pipePeerOf(c)
	return &pipeConn{Conn: c, peer: p}, nil
}

// pipePeerOf reads the identity of the process at the other end of a named pipe. It reads the client's process
// token, not a thread impersonation: clients dial with anonymous impersonation (go-winio's default), and a thread
// that impersonates an anonymous client cannot be queried for its token.
func pipePeerOf(c net.Conn) (Peer, error) {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return Peer{}, errors.New("pipe handle is not available")
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(f.Fd()), &pid); err != nil {
		return Peer{}, fmt.Errorf("client process: %w", err)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return Peer{}, fmt.Errorf("open client process: %w", err)
	}
	defer func() { _ = windows.CloseHandle(proc) }()
	var tok windows.Token
	if err := windows.OpenProcessToken(proc, windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &tok); err != nil {
		return Peer{}, fmt.Errorf("client token: %w", err)
	}
	defer func() { _ = tok.Close() }()
	return tokenPeer(tok)
}

// tokenPeer describes a primary token: its user SID and whether Administrators is enabled in it (an elevated
// administrator; an unelevated one has that group as deny-only, and IsMember reports false).
func tokenPeer(tok windows.Token) (Peer, error) {
	user, err := tok.GetTokenUser()
	if err != nil {
		return Peer{}, fmt.Errorf("client token user: %w", err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return Peer{}, err
	}
	// CheckTokenMembership requires an impersonation token, even for a read-only check.
	var identity windows.Token
	if err := windows.DuplicateTokenEx(tok, windows.TOKEN_QUERY, nil, windows.SecurityIdentification, windows.TokenImpersonation, &identity); err != nil {
		return Peer{}, fmt.Errorf("client identification token: %w", err)
	}
	defer func() { _ = identity.Close() }()
	member, err := identity.IsMember(admins)
	if err != nil {
		return Peer{}, fmt.Errorf("client token membership: %w", err)
	}
	return Peer{SID: user.User.Sid.String(), Administrator: member}, nil
}
