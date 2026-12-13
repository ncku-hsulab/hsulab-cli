//go:build connect2

package mesh

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestMeshSSHBridge(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var from, to netip.AddrPort
	var removed atomic.Int32
	register := func(client, server netip.AddrPort) (func(), error) {
		from, to = client, server
		if !from.Addr().IsLoopback() || !to.Addr().IsLoopback() || from == to {
			return nil, errors.New("invalid loopback endpoints")
		}
		// By the time the principal is visible, no listener may still exist.
		var d net.Dialer
		if unexpected, err := d.DialContext(ctx, "tcp4", server.String()); err == nil {
			_ = unexpected.Close()
			return nil, errors.New("per-login socket is still listening")
		}
		return func() { removed.Add(1) }, nil
	}
	serve := func(_ context.Context, c *net.TCPConn) error {
		if sshEndpoint(c.RemoteAddr()) != from || sshEndpoint(c.LocalAddr()) != to || removed.Load() != 0 {
			return errors.New("mismatched registration")
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		if string(buf) != "hello" {
			return errors.New("incorrect request")
		}
		_, err := io.WriteString(c, "bye")
		return err
	}
	done := make(chan error, 1)
	go func() { done <- BridgeSSH(ctx, local, register, serve) }()
	if _, err := io.WriteString(remote, "hello"); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(remote)
	if err != nil || string(data) != "bye" {
		t.Fatalf("final response: %q %v", data, err)
	}
	if err = <-done; err != nil || removed.Load() != 1 {
		t.Fatalf("bridge returned %v, removals %d", err, removed.Load())
	}
}

func TestMeshSSHBridgeCleanup(t *testing.T) {
	for _, mode := range []string{"register", "handshake", "disconnect", "revoke"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			local, remote := net.Pipe()
			defer remote.Close()
			expected := errors.New("fixture failure")
			var removed, served atomic.Int32
			register := func(_, _ netip.AddrPort) (func(), error) {
				remove := func() { removed.Add(1) }
				if mode == "register" {
					return remove, expected
				}
				return remove, nil
			}
			serve := func(child context.Context, _ *net.TCPConn) error {
				served.Add(1)
				switch mode {
				case "handshake":
					return expected
				case "disconnect":
					_ = remote.Close()
				case "revoke":
					cancel()
				}
				<-child.Done()
				return child.Err()
			}
			err := BridgeSSH(ctx, local, register, serve)
			if removed.Load() != 1 {
				t.Fatal("registration not removed exactly once")
			}
			switch mode {
			case "register", "handshake":
				if !errors.Is(err, expected) || (mode == "register" && served.Load() != 0) {
					t.Fatal("failed registration or handshake", err)
				}
			case "revoke":
				if !errors.Is(err, context.Canceled) {
					t.Fatal("revocation not propagated", err)
				}
			case "disconnect":
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestMeshSSHBridgeForeignConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	dial := func() *net.TCPConn {
		t.Helper()
		var d net.Dialer
		c, e := d.DialContext(ctx, "tcp4", ln.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c.(*net.TCPConn)
	}
	foreign := dial()
	actual := dial()
	server, err := sshAcceptPair(ln, actual)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if sshEndpoint(server.RemoteAddr()) != sshEndpoint(actual.LocalAddr()) || sshEndpoint(server.RemoteAddr()) == sshEndpoint(foreign.LocalAddr()) {
		t.Fatal("foreign client won bridge")
	}
}
