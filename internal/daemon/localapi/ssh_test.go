package localapi

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

// sshBackend serves the SSH proxy: "gpu1" is a tunnel that echoes, "gone" is refused.
type sshBackend struct {
	fakeBackend
	opened []string
}

func (b *sshBackend) ConnectStatus(context.Context) (ConnectStatus, error) {
	return ConnectStatus{}, nil
}
func (b *sshBackend) ConnectSetAccess(context.Context, ConnectAccess) error { return nil }
func (b *sshBackend) ConnectSetService(context.Context, ConnectServiceToggle) error {
	return nil
}

func (b *sshBackend) ConnectMachineAddress(context.Context, ConnectMachineRef) (ConnectMachineAddress, error) {
	return ConnectMachineAddress{}, nil
}
func (b *sshBackend) ConnectReleaseAddress(context.Context, ConnectMachineRef) error { return nil }
func (b *sshBackend) ConnectTrust(context.Context, ConnectTrust) error               { return nil }

type refusedErr struct{}

func (refusedErr) Error() string { return "tunnel refused" }
func (refusedErr) Code() string  { return "tunnel_refused" }

func (b *sshBackend) ConnectSSH(_ context.Context, machine, account string) (io.ReadWriteCloser, error) {
	if account == "" {
		return nil, refusedErr{}
	}
	if machine != "gpu1" {
		return nil, refusedErr{}
	}
	b.opened = append(b.opened, machine)
	client, server := net.Pipe()
	go func() { _, _ = io.Copy(server, server); _ = server.Close() }()
	return client, nil
}

// startSSHServer serves the local API on this platform's endpoint (testListener) and returns the
// endpoint the client dials.
func startSSHServer(t *testing.T, b ConnectBackend) string {
	t.Helper()
	ln, endpoint := testListener(t)
	srv := &http.Server{Handler: Handler(b.(Backend)), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return endpoint
}

func TestSSHProxyTakeoverEchoesAndKeepsBufferedBytes(t *testing.T) {
	b := &sshBackend{}
	sock := startSSHServer(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, br, err := DialSSHProxy(ctx, sock, "gpu1", "alice")
	if err != nil {
		t.Fatalf("DialSSHProxy: %v", err)
	}
	defer func() { _ = conn.Close() }()
	const hello = "SSH-2.0-test\r\n"
	if _, err := conn.Write([]byte(hello)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(hello))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != hello {
		t.Fatalf("echo = %q, %v", got, err)
	}
	if len(b.opened) != 1 {
		t.Fatalf("tunnels opened = %v", b.opened)
	}
}

func TestSSHProxyRefusalIsAProblemWithTheCode(t *testing.T) {
	sock := startSSHServer(t, &sshBackend{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _, err := DialSSHProxy(ctx, sock, "gone", "alice")
	var p *Problem
	if !errors.As(err, &p) || p.Code != "tunnel_refused" {
		t.Fatalf("refusal = %v", err)
	}
}

func TestSSHProxyWithoutDaemonIsADialError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _, err := DialSSHProxy(ctx, filepath.Join(t.TempDir(), "missing.sock"), "gpu1", "alice")
	var p *Problem
	if err == nil || errors.As(err, &p) {
		t.Fatalf("missing daemon error = %v, want a dial error", err)
	}
}
