//go:build connect2

package mesh

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
)

type sshMetadata struct {
	ssh.ConnMetadata
	user     string
	src, dst netip.AddrPort
}

func (m sshMetadata) User() string         { return m.user }
func (m sshMetadata) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(m.src) }
func (m sshMetadata) LocalAddr() net.Addr  { return net.TCPAddrFromAddrPort(m.dst) }

func TestMeshSSHGate(t *testing.T) {
	signer := func() ssh.Signer {
		t.Helper()
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	ca, host, login := signer(), signer(), signer()
	server := makeEndpoint(t, "server", "10.77.2.1")
	client := makeEndpoint(t, "client", "10.77.2.2")
	peer := client.peer
	peer.User, peer.ChainRootKeyID, peer.DeviceKey = "owner", "root", "sha256:machine"
	x, y := net.Pipe()
	defer x.Close()
	defer y.Close()
	n := server.start(t, peer, x)
	now := time.Now()
	idx := sshd.Index{Version: sshd.IndexVersion, MachineID: "server", Enabled: true, Entries: []sshd.IndexEntry{
		{GrantID: "owner", UserID: "owner", RootKeyID: "root", Accounts: []string{"alice"}, ValidBefore: now.Add(time.Hour).Format(time.RFC3339)},
	}}
	req := policystore.Requester{UserID: "owner", DeviceKeyID: "sha256:device", RootKeyID: "root"}
	g := SSHGate{
		Node: n, CA: ca.PublicKey(),
		Index: func(time.Time) (sshd.Index, error) { return idx, nil },
		Device: func(user, device string) (policystore.Requester, bool) {
			return req, user == req.UserID && device == req.DeviceKeyID
		},
	}
	meta := sshMetadata{user: "alice", src: netip.AddrPortFrom(peer.Binding.Address(), 51000), dst: netip.AddrPortFrom(server.peer.Binding.Address(), 22)}
	config, err := g.ServerConfig(meta.src, host)
	if err != nil {
		t.Fatal(err)
	}
	if config.NoClientAuth || config.PasswordCallback != nil || config.KeyboardInteractiveCallback != nil || config.VerifiedPublicKeyCallback == nil {
		t.Fatal("unexpected authentication methods")
	}
	certificate := func(authority ssh.Signer, id, principal string, expires time.Time) *ssh.Certificate {
		t.Helper()
		c := &ssh.Certificate{
			Key: login.PublicKey(), CertType: ssh.UserCert, KeyId: id, ValidPrincipals: []string{principal},
			ValidAfter: uint64(now.Add(-time.Hour).Unix()), ValidBefore: uint64(expires.Unix()),
		}
		if err := c.SignCert(rand.Reader, authority); err != nil {
			t.Fatal(err)
		}
		return c
	}
	const keyID = "owner:owner:sha256:device"
	end := now.Add(time.Hour)
	valid := certificate(ca, keyID, "alice", end)
	assert := func(m sshMetadata, k ssh.PublicKey, allowed bool) {
		t.Helper()
		_, err := config.PublicKeyCallback(m, k)
		if (err == nil) != allowed {
			t.Fatalf("allowed=%t err=%v", allowed, err)
		}
	}
	// A broad owner grant alone never supplies SSH accounts.
	assert(meta, valid, false)
	grant := docs.DefaultGrant("owner", docs.Grantee{Type: "owner-machines"}, docs.Ports{}, now)
	grant.SSHAccounts = []string{"alice"}
	pin, env := signed(t, docs.Policy{Type: docs.PolicyType, Machine: "server", Version: 1, Grants: []docs.Grant{grant}})
	doc, err := docs.VerifyPolicy(env, identity.Authority{Keys: []policy.PinnedKey{pin}}, "server", docs.Head{})
	if err != nil {
		t.Fatal(err)
	}
	target := authz.NewTarget(doc, "owner")
	server.policy.Store(&target)
	assert(meta, valid, true)
	assert(meta, login.PublicKey(), false)
	assert(meta, certificate(signer(), keyID, "alice", end), false)
	assert(meta, certificate(ca, keyID, "alice", now.Add(-time.Minute)), false)
	assert(meta, certificate(ca, keyID, "root", end), false)
	assert(meta, certificate(ca, "owner:admin:sha256:device", "alice", end), false)
	assert(meta, certificate(ca, "owner:owner:sha256:machine", "alice", end), false)
	wrong := meta
	wrong.src = netip.AddrPortFrom(meta.src.Addr(), 51001)
	assert(wrong, valid, false)
	idx.RevokedDeviceKeys = policy.Revocations{req.UserID: {req.DeviceKeyID: {}}}
	assert(meta, valid, false)
	idx.RevokedDeviceKeys = nil
	idx.MachineID = "another"
	assert(meta, valid, false)
	idx.MachineID = "server"
	req.RootKeyID = "other"
	idx.Entries[0].RootKeyID = "other"
	assert(meta, valid, false)
	req.RootKeyID = "root"
	idx.Entries[0].RootKeyID = "root"
	perms, err := config.PublicKeyCallback(meta, valid)
	if err != nil {
		t.Fatal(err)
	}
	idx.Enabled = false
	if _, err := config.VerifiedPublicKeyCallback(meta, valid, perms, ssh.KeyAlgoED25519); err == nil {
		t.Fatal("revoked between key offer and verification")
	}
	idx.Enabled = true
	n.Revoke(meta.src.Addr())
	assert(meta, valid, false)
}
