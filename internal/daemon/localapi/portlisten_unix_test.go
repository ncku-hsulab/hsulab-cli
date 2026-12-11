//go:build darwin || linux

package localapi

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// portListenBackend is a Backend whose owner-port listener is supplied by the test.
type portListenBackend struct {
	fakeBackend
	listen func(ctx context.Context, req ConnectPortRequest) (net.Listener, error)
	asked  chan ConnectPortRequest
}

func (p *portListenBackend) ConnectPortListener(ctx context.Context, req ConnectPortRequest) (net.Listener, error) {
	p.asked <- req
	return p.listen(ctx, req)
}

// startPortServer serves the API with b on a Unix socket that admits this process.
func startPortServer(t *testing.T, b Backend) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hsp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	ln, err := ListenUnix(path, Allowlist{UIDs: []int{os.Getuid()}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = Serve(ctx, ln, b) }()
	return path
}

// The listening socket travels over SCM_RIGHTS: the peer gets a working listener on the port the daemon bound, and the
// daemon keeps no descriptor of its own once the answer is sent (here its listener is closed by the handler).
func TestPortListenerPassesTheSocket(t *testing.T) {
	b := &portListenBackend{asked: make(chan ConnectPortRequest, 1), listen: func(ctx context.Context, req ConnectPortRequest) (net.Listener, error) {
		var lc net.ListenConfig
		return lc.Listen(ctx, "tcp", "127.0.0.1:0")
	}}
	path := startPortServer(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ln, err := NewClient(path).PostListener(ctx, "connect/port-listener", []byte(`{"machineId":"m1","port":18765}`))
	if err != nil {
		t.Fatalf("PostListener: %v", err)
	}
	defer func() { _ = ln.Close() }()
	if got := <-b.asked; got.MachineID != "m1" || got.Port != 18765 {
		t.Fatalf("backend got %+v", got)
	}
	addr := ln.Addr().String()
	go func() {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return
		}
		_, _ = c.Write([]byte("ping"))
		_ = c.Close()
	}()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("accept on the passed socket: %v", err)
	}
	defer func() { _ = conn.Close() }()
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "ping" {
		t.Fatalf("read on the passed socket = %q, %v", got, err)
	}
}

// A refusal comes back as a Problem with the daemon's code, and no descriptor is left behind.
func TestPortListenerRefusalKeepsTheCode(t *testing.T) {
	b := &portListenBackend{asked: make(chan ConnectPortRequest, 1), listen: func(context.Context, ConnectPortRequest) (net.Listener, error) {
		return nil, &Problem{Code: "forbidden", Message: "not the owner"}
	}}
	path := startPortServer(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ln, err := NewClient(path).PostListener(ctx, "connect/port-listener", []byte(`{"machineId":"m1","port":22}`))
	if ln != nil {
		_ = ln.Close()
		t.Fatal("a refused request returned a listener")
	}
	var p *Problem
	if err == nil || !errors.As(err, &p) || p.Code != "forbidden" {
		t.Fatalf("err = %v, want Problem forbidden", err)
	}
}

// A port another socket holds is reported as local_port_in_use: the code is classified from the bind error.
func TestPortListenCodeClassifiesBindErrors(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		code string
	}{
		"in use":     {syscall.EADDRINUSE, "local_port_in_use"},
		"permission": {syscall.EACCES, "local_port_permission"},
		"other":      {syscall.EINVAL, "local_port_failed"},
	} {
		if got := PortListenCode(c.err); got != c.code {
			t.Errorf("%s: PortListenCode = %s, want %s", name, got, c.code)
		}
	}
}
