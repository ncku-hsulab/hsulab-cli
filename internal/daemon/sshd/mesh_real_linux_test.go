//go:build connect2

package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// TestRealOverlaySSH uses the disposable Linux fixture from tools/realsshd.sh.
// The private inetd instance reads the default system host key, so create one
// for this container and pin it on every connection, including refusal cases.
func TestRealOverlaySSH(t *testing.T) {
	bin := os.Getenv(RealSSHDEnv)
	if bin == "" {
		t.Skip(RealSSHDEnv + " is not set (requires the real-sshd test container)")
	}
	if os.Geteuid() != 0 {
		t.Fatal("the real-sshd test runs as root in a container")
	}
	// Never replace a workstation host key, even if the test variable leaked.
	if _, err := os.Stat("/.dockerenv"); err != nil {
		if _, err := os.Stat("/run/.containerenv"); err != nil {
			t.Fatal("requires a disposable Docker or Podman container")
		}
	}
	logs := listenSystemLog(t)
	ensureAccount(t, realSSHDAccount)
	if err := os.MkdirAll("/run/sshd", 0o755); err != nil {
		t.Fatal(err)
	}
	newKey := func() (ssh.Signer, ed25519.PrivateKey) {
		t.Helper()
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(private)
		if err != nil {
			t.Fatal(err)
		}
		return signer, private
	}
	host, private := newKey()
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	const hostPath = "/etc/ssh/ssh_host_ed25519_key"
	mustWrite(t, hostPath, pem.EncodeToMemory(block), 0o600)
	mustWrite(t, hostPath+".pub", ssh.MarshalAuthorizedKey(host.PublicKey()), 0o644)
	ca, _ := newKey()
	mustWrite(t, CAFile, ssh.MarshalAuthorizedKey(ca.PublicKey()), 0o644)
	mustWrite(t, HelperFile, HelperScript(bin), 0o755)
	accounts := []string{realSSHDAccount}
	if _, err := WriteIndex(IndexFile, Index{Version: IndexVersion, Enabled: true, Entries: []IndexEntry{{
		GrantID: policystore.GrantOwner, UserID: tunnelUser, RootKeyID: testRoot, Accounts: accounts,
		ValidBefore: time.Now().Add(IndexOwnerTTL).UTC().Format(time.RFC3339),
	}}}); err != nil {
		t.Fatal(err)
	}
	table, err := NewTunnelTable(TunnelsFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := table.SetActive(true); err != nil {
		t.Fatal(err)
	}
	owner, _ := newKey()
	other, _ := newKey()
	// A bare key that would be accepted by a conventional LAN configuration
	// must still fail through the dedicated certificate-only process.
	mustWrite(t, "/home/"+realSSHDAccount+"/.ssh/authorized_keys", ssh.MarshalAuthorizedKey(owner.PublicKey()), 0o644)
	certify := func(signer ssh.Signer, device string) ssh.Signer {
		t.Helper()
		cert := &ssh.Certificate{
			Key: signer.PublicKey(), CertType: ssh.UserCert, KeyId: tunnelUser + ":" + policystore.GrantOwner + ":" + device,
			ValidPrincipals: accounts, ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()),
			ValidBefore: uint64(time.Now().Add(time.Hour).Unix()),
		}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewCertSigner(cert, signer)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for _, tc := range []struct {
		name   string
		signer ssh.Signer
		allow  bool
		reason string
	}{
		{"owner certificate", certify(owner, tunnelDev), true, ReasonActive},
		{"other device certificate", certify(other, "sha256:bb"), false, ReasonTunnelDeviceMismatch},
		{"bare authorized key", owner, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			deadline, _ := ctx.Deadline()
			_ = ln.SetDeadline(deadline)
			addr := ln.Addr().String()
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(deadline)
			server, err := ln.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			unregister, err := table.OpenMeshOwner(server.RemoteAddr().(*net.TCPAddr).AddrPort(), server.LocalAddr().(*net.TCPAddr).AddrPort(),
				tunnelUser, testRoot, []string{tunnelDev}, accounts)
			if err != nil {
				t.Fatal(err)
			}
			defer unregister()
			done := make(chan error, 1)
			go func() {
				err := ServeOverlay(ctx, server)
				_ = server.Close()
				done <- err
			}()
			defer func() {
				cancel()
				serveErr := <-done
				if t.Failed() {
					t.Logf("ServeOverlay: %v\nsystem log:\n%s", serveErr, logs.text())
				}
			}()
			c, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
				User: realSSHDAccount, Auth: []ssh.AuthMethod{ssh.PublicKeys(tc.signer)},
				HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}, HostKeyCallback: ssh.FixedHostKey(host.PublicKey()),
			})
			if err != nil {
				if tc.allow || !strings.Contains(err.Error(), "unable to authenticate") {
					t.Fatalf("unexpected SSH handshake failure: %v", err)
				}
				if tc.reason != "" {
					logs.waitFor(t, "certificate login refused: reason="+tc.reason+" ")
				}
				return
			}
			client := ssh.NewClient(c, chans, reqs)
			defer func() { _ = client.Close() }()
			if !tc.allow {
				t.Fatal("SSH accepted an unauthorized login")
			}
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			out, err := session.Output("id -un")
			if err != nil || strings.TrimSpace(string(out)) != realSSHDAccount {
				t.Fatalf("owner login: %q, %v", out, err)
			}
			logs.waitFor(t, "certificate login allowed: reason="+tc.reason+" ")
		})
	}
}
