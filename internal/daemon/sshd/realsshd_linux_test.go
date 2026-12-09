package sshd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// RealSSHDEnv names the hsulab binary the real-sshd test installs as the principals helper. tools/realsshd.sh sets it
// inside a throwaway container, as root: the test writes the production files (/etc/hsulab, the helper script) and
// runs a real sshd, so it must never run on a developer's machine directly.
const RealSSHDEnv = "HSULAB_REAL_SSHD_BINARY"

const realSSHDAccount = "hsulab-test"

// A Portal-certificate login through a real OpenSSH sshd, its real %C and the real helper binary run as nobody: the
// owner's and an administrator's certificate log in through the tunnel hsulabd recorded for them, and are refused
// without it, through another chain root's tunnel or through another device's tunnel. A tunnel bound to one login
// account (PROTOCOL.md 12.28) logs in only as that account, and an administrator whose root was turned off still logs
// in as the other account but no longer as root. Each answer reaches the system log. hsulabd v0.1.29 passed every
// unit test and refused every login here (no_tunnel: %C order).
func TestRealSSHDTunnelBinding(t *testing.T) {
	bin := os.Getenv(RealSSHDEnv)
	if bin == "" {
		t.Skip(RealSSHDEnv + " is not set (tools/realsshd.sh runs this test in a container)")
	}
	if os.Geteuid() != 0 {
		t.Fatal("the real-sshd test runs as root in a container")
	}
	sshdPath, err := exec.LookPath("sshd")
	if err != nil {
		sshdPath = "/usr/sbin/sshd"
	}
	ensureAccount(t, realSSHDAccount)
	logs := listenSystemLog(t)

	const (
		userID = "3b42a36f-c039-4a23-aa67-6d2faf1c4183"
		root   = "sha256:2d2fe0eae6df36666011d06052eaca7769431d1972931210bf2afbf894cf0074"
		device = "sha256:9e6dc4f2ccf29bcdca56c354b8a66feeb9213596993247385167f4d570db88ff"
	)
	caPub, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	sshCA, _ := ssh.NewPublicKey(caPub)
	mustWrite(t, CAFile, ssh.MarshalAuthorizedKey(sshCA), 0o644)
	// The helper as v0.1.29 wrote it: it calls "hsulab ssh principals", which this binary no longer has.
	mustWrite(t, HelperFile, []byte("#!/bin/sh\n# Managed by hsulabd. sshd runs this as nobody with the login name, the certificate key ID and the connection endpoint.\nexec "+bin+" ssh principals \"$@\"\n"), 0o755)
	until := time.Now().Add(IndexOwnerTTL).UTC().Format(time.RFC3339)
	// writeIndex is what hsulabd writes after applying a policy: the administrators' accounts follow adminsAllowed.
	writeIndex := func(adminAccounts ...string) {
		t.Helper()
		if _, err := WriteIndex(IndexFile, Index{Version: IndexVersion, Enabled: true, Entries: []IndexEntry{
			{GrantID: policystore.GrantOwner, UserID: userID, RootKeyID: root, Accounts: []string{realSSHDAccount}, ValidBefore: until},
			{GrantID: policystore.GrantAdmin, UserID: userID, RootKeyID: root, Accounts: adminAccounts, ValidBefore: until},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	writeIndex(realSSHDAccount, "root")
	table, err := NewTunnelTable(TunnelsFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := table.SetActive(true); err != nil {
		t.Fatal(err)
	}

	addr := startSSHD(t, sshdPath)
	server := netip.MustParseAddrPort(addr)
	// login dials sshd as hsulabd does (serveSSH: TCP to loopback), records the tunnel under the connection's local
	// endpoint (openTunnel) when tunnel is set, bound to the login account `bound` names ("" for a client before
	// v0.20.0), and logs in with a certificate whose key ID names grant and device.
	login := func(account, grant string, tunnel *policystore.Requester, bound string) (string, error) {
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		if tunnel != nil {
			local := netip.MustParseAddrPort(conn.LocalAddr().String())
			if err := table.Open(local, server, *tunnel, grant, bound); err != nil {
				t.Fatal(err)
			}
			defer table.Close(local)
		}
		_, userKey, _ := ed25519.GenerateKey(rand.Reader)
		signer, _ := ssh.NewSignerFromKey(userKey)
		cert := &ssh.Certificate{
			Key: signer.PublicKey(), KeyId: userID + ":" + grant + ":" + device, CertType: ssh.UserCert,
			ValidPrincipals: []string{account}, ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()),
			ValidBefore: uint64(time.Now().Add(time.Hour).Unix()),
		}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		certSigner, err := ssh.NewCertSigner(cert, signer)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		c, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
			User: account, Auth: []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		})
		if err != nil {
			return "", err
		}
		client := ssh.NewClient(c, chans, reqs)
		defer func() { _ = client.Close() }()
		sess, err := client.NewSession()
		if err != nil {
			return "", err
		}
		defer func() { _ = sess.Close() }()
		out, err := sess.Output("id -un")
		return strings.TrimSpace(string(out)), err
	}

	owner := policystore.Requester{UserID: userID, RootKeyID: root, DeviceKeyID: device, Owner: true}
	// Updated in place, the old helper refuses every login: the failure mode this step exists for.
	if _, err := login(realSSHDAccount, policystore.GrantOwner, &owner, ""); err == nil {
		t.Fatal("the v0.1.29 helper allowed a login with this binary; the update test proves nothing")
	}
	// What hsulabd does first at start (daemoncmd run): rewrite the helper for this binary.
	if changed, err := NewMode(Options{Binary: bin}).RefreshHelper(); err != nil || !changed {
		t.Fatalf("RefreshHelper: %v %v", changed, err)
	}
	if who, err := login(realSSHDAccount, policystore.GrantOwner, &owner, ""); err != nil || who != realSSHDAccount {
		t.Fatalf("owner login through its tunnel: %q, %v\nsshd log:\n%s", who, err, logs.text())
	}
	admin := policystore.Requester{UserID: userID, RootKeyID: root, DeviceKeyID: device, Admin: true}
	if who, err := login("root", policystore.GrantAdmin, &admin, ""); err != nil || who != "root" {
		t.Fatalf("administrator root login through its tunnel: %q, %v\nsystem log:\n%s", who, err, logs.text())
	}
	// A tunnel bound to its login account logs in as that account.
	if who, err := login(realSSHDAccount, policystore.GrantOwner, &owner, realSSHDAccount); err != nil || who != realSSHDAccount {
		t.Fatalf("owner login through a tunnel bound to %s: %q, %v\nsystem log:\n%s", realSSHDAccount, who, err, logs.text())
	}
	if who, err := login("root", policystore.GrantAdmin, &admin, "root"); err != nil || who != "root" {
		t.Fatalf("administrator login through a tunnel bound to root: %q, %v\nsystem log:\n%s", who, err, logs.text())
	}
	otherRoot, otherDevice := owner, owner
	otherRoot.RootKeyID = "sha256:another-root"
	otherDevice.DeviceKeyID = "sha256:another-device"
	refusals := []struct {
		name   string
		tunnel *policystore.Requester
		reason string
	}{
		{"no tunnel", nil, ReasonNoTunnel},
		{"another chain root's tunnel", &otherRoot, ReasonTunnelRootMismatch},
		{"another device's tunnel", &otherDevice, ReasonTunnelDeviceMismatch},
	}
	for _, r := range refusals {
		if _, err := login(realSSHDAccount, policystore.GrantOwner, r.tunnel, ""); err == nil {
			t.Fatalf("%s: login allowed", r.name)
		}
		logs.waitFor(t, "certificate login refused: reason="+r.reason+" ")
	}
	logs.waitFor(t, "certificate login allowed: reason=active user=\"root\"")

	// A tunnel bound to root cannot carry a login as another account, even one the administrators may use.
	if _, err := login(realSSHDAccount, policystore.GrantAdmin, &admin, "root"); err == nil {
		t.Fatal("a tunnel bound to root logged in as " + realSSHDAccount)
	}
	logs.waitFor(t, "certificate login refused: reason="+ReasonTunnelAccountMismatch+" ")

	// The administrators' root turned off (a signed version without root): the other account still logs in, root
	// does not, through an unbound or a bound tunnel.
	writeIndex(realSSHDAccount)
	if who, err := login(realSSHDAccount, policystore.GrantAdmin, &admin, realSSHDAccount); err != nil || who != realSSHDAccount {
		t.Fatalf("administrator login as %s after root off: %q, %v\nsystem log:\n%s", realSSHDAccount, who, err, logs.text())
	}
	for _, bound := range []string{"", "root"} {
		if _, err := login("root", policystore.GrantAdmin, &admin, bound); err == nil {
			t.Fatalf("administrator root login after root off (tunnel bound to %q) allowed", bound)
		}
	}
	logs.waitFor(t, "certificate login refused: reason="+ReasonWrongAccount+" ")
}

// ensureAccount creates a login account without a password ("*", not locked: sshd refuses a locked account).
func ensureAccount(t *testing.T, name string) {
	t.Helper()
	if _, err := user.Lookup(name); err == nil {
		return
	}
	if out, err := exec.CommandContext(context.Background(), "useradd", "-m", "-s", "/bin/sh", "-p", "*", name).CombinedOutput(); err != nil {
		t.Fatalf("useradd: %v: %s", err, out)
	}
}

func mustWrite(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// startSSHD runs sshd in the foreground on a free loopback port with a fresh host key and the production drop-in.
func startSSHD(t *testing.T, sshdPath string) string {
	t.Helper()
	dir := t.TempDir()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	block, err := ssh.MarshalPrivateKey(hostPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	hostKey := filepath.Join(dir, "host_ed25519")
	mustWrite(t, hostKey, pem.EncodeToMemory(block), 0o600)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	_, port, _ := net.SplitHostPort(addr)
	cfg := filepath.Join(dir, "sshd_config")
	mustWrite(t, cfg, append([]byte(fmt.Sprintf("Port %s\nListenAddress 127.0.0.1\nHostKey %s\nPidFile none\nUsePAM no\nAuthorizedKeysFile none\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\nLogLevel VERBOSE\n", port, hostKey)), DropIn()...), 0o600)
	if err := os.MkdirAll("/run/sshd", 0o755); err != nil {
		t.Fatal(err)
	}
	// OpenSSH 9.8+ drops a source after a few failed logins (PerSourcePenalties); the test's refusals all come from
	// 127.0.0.1, so a later allowed login would see EOF. Off only for this test sshd, and only where sshd knows it.
	if exec.CommandContext(context.Background(), sshdPath, "-t", "-f", cfg, "-o", "PerSourcePenalties=no").Run() == nil {
		data, _ := os.ReadFile(cfg)
		mustWrite(t, cfg, append([]byte("PerSourcePenalties no\n"), data...), 0o600)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, sshdPath, "-D", "-e", "-f", cfg)
	var stderr lockedBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("sshd log:\n%s", stderr.String())
		}
	})
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr); err == nil {
			_ = c.Close()
			return addr
		}
	}
	t.Fatalf("sshd did not start:\n%s", stderr.String())
	return ""
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// systemLogCapture is /dev/log in the container: a datagram socket that keeps what the helper logged.
type systemLogCapture struct{ buf lockedBuffer }

func (c *systemLogCapture) text() string { return c.buf.String() }

func (c *systemLogCapture) waitFor(t *testing.T, s string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if strings.Contains(c.text(), s) {
			return
		}
	}
	t.Fatalf("system log has no %q:\n%s", s, c.text())
}

func listenSystemLog(t *testing.T) *systemLogCapture {
	t.Helper()
	const path = "/dev/log"
	if _, err := os.Lstat(path); err == nil {
		t.Fatal("/dev/log exists: run the real-sshd test in its container (tools/realsshd.sh)")
	}
	conn, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "unixgram", path)
	if err != nil {
		t.Fatal(err)
	}
	// The helper runs as nobody.
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	c := &systemLogCapture{}
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = c.buf.Write(append(bytes.TrimSpace(buf[:n]), '\n'))
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		_ = os.Remove(path)
	})
	return c
}
