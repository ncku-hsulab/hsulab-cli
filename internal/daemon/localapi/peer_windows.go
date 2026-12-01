//go:build windows

package localapi

import (
	"errors"
	"fmt"
	"net"
	"runtime"

	"golang.org/x/sys/windows"
)

var (
	advapi32                 = windows.NewLazySystemDLL("advapi32.dll")
	procImpersonateNamedPipe = advapi32.NewProc("ImpersonateNamedPipeClient")
	procRevertToSelf         = advapi32.NewProc("RevertToSelf")
)

// pipeListener checks each accepted pipe connection's client token before the connection is returned.
// The pipe's security descriptor already admits only the owner and Administrators; this records which
// of the two the client is, so the API can tell an elevated administrator from the owner's ordinary token.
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

func (l pipeListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		p, err := pipePeerOf(c)
		if err != nil {
			_ = c.Close()
			continue
		}
		return &pipeConn{Conn: c, peer: p}, nil
	}
}

// pipePeerOf reads the identity of the client on a named pipe by impersonating it for the duration of the
// query. The thread stays locked to this goroutine while it impersonates; a failed RevertToSelf leaves the
// thread locked, so the runtime ends it instead of reusing a thread that still holds the client's token.
func pipePeerOf(c net.Conn) (Peer, error) {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return Peer{}, errors.New("pipe handle is not available")
	}
	runtime.LockOSThread()
	r, _, err := procImpersonateNamedPipe.Call(f.Fd())
	if r == 0 {
		runtime.UnlockOSThread()
		return Peer{}, fmt.Errorf("impersonate pipe client: %w", err)
	}
	defer func() {
		if rr, _, _ := procRevertToSelf.Call(); rr != 0 {
			runtime.UnlockOSThread()
		}
	}()
	return currentThreadPeer()
}

// currentThreadPeer reads the token of the thread that is impersonating a client.
func currentThreadPeer() (Peer, error) {
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, false, &tok); err != nil {
		return Peer{}, fmt.Errorf("open client token: %w", err)
	}
	defer func() { _ = tok.Close() }()
	user, err := tok.GetTokenUser()
	if err != nil {
		return Peer{}, fmt.Errorf("client token user: %w", err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return Peer{}, err
	}
	member, err := tok.IsMember(admins)
	if err != nil {
		return Peer{}, fmt.Errorf("client token membership: %w", err)
	}
	return Peer{SID: user.User.Sid.String(), Administrator: member}, nil
}
