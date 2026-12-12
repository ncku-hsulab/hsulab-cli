//go:build connect2

package mesh

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
)

var errSSH = errors.New("overlay SSH login denied")

// SSHGate is for a dedicated overlay SSH server only. Device must resolve the
// currently active login key and chain from verified local state. A machine key
// proves a WireGuard peer, never a person's login device. Index must return the
// target's current, locally verified certificate principal and account mapping.
type SSHGate struct {
	Node   *Node
	CA     ssh.PublicKey
	Index  func(time.Time) (sshd.Index, error)
	Device func(userID, deviceKeyID string) (policystore.Requester, bool)
}

// ServerConfig belongs to a single accepted connection. Capture its attachment
// before SSH negotiation, so a reconnect at the same IP cannot inherit a login.
// The host signer must be the one whose key the clients pin for this machine.
func (g SSHGate) ServerConfig(source netip.AddrPort, host ssh.Signer) (*ssh.ServerConfig, error) {
	if g.Node == nil || g.CA == nil || g.Index == nil || g.Device == nil || host == nil || source.Port() == 0 {
		return nil, errSSH
	}
	g.Node.gate.mu.Lock()
	r := g.Node.peers[source.Addr()]
	g.Node.gate.mu.Unlock()
	if r == nil || !g.attached(source.Addr(), r, time.Now()) {
		return nil, errSSH
	}
	ca := g.CA.Marshal()
	checker := ssh.CertChecker{IsUserAuthority: func(key ssh.PublicKey) bool {
		return key != nil && bytes.Equal(key.Marshal(), ca)
	}}
	authorize := func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		cert, ok := key.(*ssh.Certificate)
		// Browser terminal certificates carry a loopback-only source constraint.
		// They require their own authenticated ingress and cannot be used here.
		if !ok || cert == nil || cert.Signature == nil || len(cert.CriticalOptions) != 0 || len(cert.ValidPrincipals) != 1 ||
			!policy.ValidAccount(conn.User()) || sshEndpoint(conn.RemoteAddr()) != source ||
			sshEndpoint(conn.LocalAddr()) != netip.AddrPortFrom(g.Node.Binding().Address(), 22) {
			return nil, errSSH
		}
		perms, err := checker.Authenticate(conn, cert)
		if err != nil || !g.login(r, source.Addr(), cert.KeyId, conn.User(), time.Now()) {
			return nil, errSSH
		}
		return perms, nil
	}
	conf := &ssh.ServerConfig{
		PublicKeyCallback: authorize,
		// PublicKeyCallback can be just an unsigned query. Recheck revocations
		// and certificate lifetime after proving possession of the private key.
		VerifiedPublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey, _ *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			return authorize(conn, key)
		},
	}
	conf.AddHostKey(host)
	return conf, nil
}

func sshEndpoint(addr net.Addr) netip.AddrPort {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || tcp == nil || tcp.Port < 1 || tcp.Port > 65535 {
		return netip.AddrPort{}
	}
	ep := tcp.AddrPort()
	return netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port())
}

func (g SSHGate) attached(ip netip.Addr, r *remote, now time.Time) bool {
	g.Node.gate.mu.Lock()
	defer g.Node.gate.mu.Unlock()
	if g.Node.peers[ip] != r || r.revoked.Load() || r.peer.Revoked || !r.peer.Binding.Valid(now) || !g.Node.Binding().Valid(now) {
		return false
	}
	select {
	case <-r.link.done:
		return false
	case <-g.Node.Done():
		return false
	default:
		return true
	}
}

func (g SSHGate) login(r *remote, ip netip.Addr, keyID, account string, now time.Time) bool {
	parts := strings.SplitN(keyID, ":", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return false
	}
	user, grant, device := parts[0], parts[1], parts[2]
	req, ok := g.Device(user, device)
	if !ok || req.Machine || req.UserID != user || req.DeviceKeyID != device || req.RootKeyID == "" {
		return false
	}
	p := r.peer
	switch p.Kind {
	case "machine":
		if p.Owner != user || p.User != user || p.ChainRootKeyID != req.RootKeyID {
			return false
		}
	case "shared":
		// Target.MatchedGrant permits only explicit group grants for this kind.
	default:
		return false
	}
	idx, err := g.Index(now)
	if err != nil || idx.Version != sshd.IndexVersion || idx.MachineID != g.Node.Binding().Node() {
		return false
	}
	target := g.Node.gate.policy()
	q := authz.Packet{Source: ip, Key: p.Binding.PublicKey(), Protocol: "TCP", Port: 22, Account: account, ConnectCertificate: true}
	if target.Machine() != idx.MachineID || target.MatchedGrant(p, q, now) != grant {
		return false
	}
	carrier := sshd.Carrier{Entry: sshd.TunnelEntry{
		UserID: req.UserID, DeviceKeyID: req.DeviceKeyID, RootKeyID: req.RootKeyID, GrantID: grant, Account: account,
	}}
	_, reason := sshd.Decide(idx, keyID, account, now, carrier)
	return reason == sshd.ReasonActive && g.attached(ip, r, now)
}
