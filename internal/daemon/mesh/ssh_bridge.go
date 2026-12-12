//go:build connect2

package mesh

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
)

// BridgeSSH takes ownership of one already authorized overlay stream. Only
// the connected server socket is passed to the per-login OpenSSH process.
// register must supply cleanup even on a partially failed registration. serve
// must honor cancellation, wait for the process and leave both sockets to us.
func BridgeSSH(ctx context.Context, stream net.Conn, register func(client, server netip.AddrPort) (func(), error), serve func(context.Context, *net.TCPConn) error) error {
	if stream == nil {
		return errSSH
	}
	closeStream := sync.OnceFunc(func() { _ = stream.Close() })
	defer closeStream()
	if register == nil || serve == nil {
		return errSSH
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	client, server, err := sshLoopbackPair(ctx)
	if err != nil {
		return err
	}
	var remove func()
	release := sync.OnceFunc(func() {
		if remove != nil {
			remove()
		}
		_ = client.Close()
		_ = server.Close()
	})
	defer release()
	if err := ctx.Err(); err != nil {
		return err
	}

	remove, err = register(sshEndpoint(client.LocalAddr()), sshEndpoint(server.LocalAddr()))
	if err != nil {
		return err
	}
	if remove == nil {
		return errSSH
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	run, cancel := context.WithCancel(ctx)
	defer cancel()

	served := make(chan error, 1)
	read := make(chan error, 1)
	wrote := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Go(func() { served <- serve(run, server) })
	wg.Go(func() { _, e := io.Copy(client, stream); read <- e })
	wg.Go(func() { _, e := io.Copy(stream, client); wrote <- e })

	select {
	case <-ctx.Done():
		err = ctx.Err()
	case err = <-read:
		// SSH disconnect or transport failure. There is no separate request
		// half-close on this stream: interrupt the dedicated login promptly.
	case err = <-wrote:
	case err = <-served:
		if err == nil {
			// Preserve an SSH exit status or disconnect already queued by the
			// child, without waiting indefinitely for a stalled remote reader.
			_ = server.CloseWrite()
			select {
			case err = <-wrote:
			case <-ctx.Done():
				err = ctx.Err()
			case <-time.After(time.Second):
				err = context.DeadlineExceeded
			}
		}
	}
	// A principals entry must never survive reuse of the client port.
	cancel()
	release()
	closeStream()
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// Connect our own dialer before accepting anything. A local process racing
// the listener cannot own the reverse of our live four-tuple. Reject every
// other connection and close the listener before publishing any login state.
func sshLoopbackPair(ctx context.Context) (*net.TCPConn, *net.TCPConn, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp4", ln.Addr().String())
	if err != nil {
		return nil, nil, err
	}
	client, ok := conn.(*net.TCPConn)
	if !ok {
		_ = conn.Close()
		return nil, nil, errors.New("expected a TCP socket")
	}
	server, err := sshAcceptPair(ln, client)
	if err != nil {
		_ = client.Close()
		return nil, nil, err
	}
	return client, server, nil
}

func sshAcceptPair(ln net.Listener, client *net.TCPConn) (*net.TCPConn, error) {
	src, dst := sshEndpoint(client.LocalAddr()), sshEndpoint(client.RemoteAddr())
	if !src.Addr().IsLoopback() || !dst.Addr().IsLoopback() || src == dst || dst != sshEndpoint(ln.Addr()) {
		return nil, errSSH
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return nil, err
		}
		if server, ok := conn.(*net.TCPConn); ok && sshEndpoint(server.RemoteAddr()) == src && sshEndpoint(server.LocalAddr()) == dst {
			return server, nil
		}
		_ = conn.Close()
	}
}

// Both browser and owner sessions follow the same disconnect and revocation
// rules. Only the authorization callback and the tunnel entry differ.
func watchSSH(parent context.Context, disconnected <-chan struct{}, allowed func() bool, stream net.Conn, register func(netip.AddrPort, netip.AddrPort) (func(), error)) error {
	ctx, cancel := context.WithCancel(parent)
	var watch sync.WaitGroup
	watch.Go(func() {
		defer cancel()
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-disconnected:
				return
			case <-tick.C:
				if !allowed() {
					return
				}
			}
		}
	})
	defer func() { cancel(); watch.Wait() }()
	return BridgeSSH(ctx, stream, register, sshd.ServeOverlay)
}
