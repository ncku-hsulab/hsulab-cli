//go:build connect2 && unix

package sshd

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOverlayFiles(t *testing.T) {
	p := Paths{Root: t.TempDir()}
	files := map[string][]byte{
		p.CA(): caLine(), p.Helper(): HelperScript(BinaryFile),
		p.Index(): []byte("{}"), p.Tunnels(): []byte("{}"),
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if path == p.Helper() {
			if err := os.Chmod(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	for path, data := range files {
		write(path, data)
	}
	if err := checkOverlayFiles(p); err != nil {
		t.Fatal(err)
	}
	denied := func() {
		t.Helper()
		if err := checkOverlayFiles(p); !errors.Is(err, ErrPortalCertUnsupported) {
			t.Fatalf("incomplete installation accepted: %v", err)
		}
	}
	for path, data := range files {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		denied()
		write(path, data)
	}
	if err := os.Chmod(p.Helper(), 0o600); err != nil {
		t.Fatal(err)
	}
	denied()
	write(p.Helper(), files[p.Helper()])
	write(p.CA(), []byte("invalid CA"))
	denied()
	write(p.CA(), append(caLine(), caLine()...))
	denied()
}

func TestOverlayCertificateConfig(t *testing.T) {
	args := overlayArgs(false)
	if !slices.Equal(args[:3], []string{"-i", "-f", "/dev/null"}) {
		t.Fatal("expected isolated inetd mode")
	}
	options := map[string]string{}
	for i := 3; i < len(args); i += 2 {
		if args[i] != "-o" || i+1 >= len(args) {
			t.Fatalf("unexpected option %s", args[i])
		}
		name, value, ok := strings.Cut(args[i+1], " ")
		if !ok || options[name] != "" {
			t.Fatalf("invalid or repeated option %s", name)
		}
		options[name] = value
	}
	for key, want := range map[string]string{
		"AuthenticationMethods":           "publickey",
		"PubkeyAcceptedAlgorithms":        "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"TrustedUserCAKeys":               CAFile,
		"AuthorizedPrincipalsCommand":     HelperFile + " %u %i %C",
		"AuthorizedPrincipalsCommandUser": "nobody",
		"AuthorizedKeysFile":              "none",
		"AuthorizedKeysCommand":           "none",
		"AuthorizedPrincipalsFile":        "none",
		"PasswordAuthentication":          "no",
		"KbdInteractiveAuthentication":    "no",
		"HostbasedAuthentication":         "no",
		"PermitRootLogin":                 "no",
		"UsePAM":                          "yes",
		"Subsystem":                       "sftp internal-sftp",
	} {
		if options[key] != want {
			t.Errorf("unexpected %s value %q", key, options[key])
		}
	}
	if !slices.Contains(overlayArgs(true), "PermitRootLogin prohibit-password") {
		t.Fatal("missing explicit root certificate mode")
	}
}

// Exercise the descriptor handoff and process cancellation with cat on
// loopback. Never execute sshd, inspect real keys or authenticate a user.
func TestOverlayProcess(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	_ = listener.SetDeadline(deadline)
	peer, err := (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = peer.SetDeadline(deadline)
	conn, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cmd := exec.CommandContext(ctx, "/bin/cat")
	done := make(chan error, 1)
	go func() { done <- runOverlay(ctx, conn, cmd) }()
	roundTrip := func(from, to net.Conn) {
		t.Helper()
		if _, err := io.WriteString(from, "ping"); err != nil {
			t.Fatal(err)
		}
		var b [4]byte
		if _, err := io.ReadFull(to, b[:]); err != nil || string(b[:]) != "ping" {
			t.Fatalf("socket I/O: %v", err)
		}
	}
	roundTrip(peer, peer)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || cmd.ProcessState == nil || cmd.ProcessState.Success() {
			t.Fatalf("child still running or unexpected exit: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("session cancellation timed out")
	}
	_ = conn.SetDeadline(deadline)
	roundTrip(conn, peer)
	roundTrip(peer, conn)
}
