//go:build connect2

package mesh

import (
	"context"
	"net"
	"net/netip"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
)

// terminalConn supplies net.Conn metadata for BridgeSSH. All I/O must use
// Noise, including io.Copy (do not embed the underlying TCP connection).
type terminalConn struct {
	*noise.Conn
	wire net.Conn
}

func (c terminalConn) LocalAddr() net.Addr                { return c.wire.LocalAddr() }
func (c terminalConn) RemoteAddr() net.Addr               { return c.wire.RemoteAddr() }
func (c terminalConn) SetReadDeadline(t time.Time) error  { return c.wire.SetReadDeadline(t) }
func (c terminalConn) SetWriteDeadline(t time.Time) error { return c.wire.SetWriteDeadline(t) }

type terminalLogin struct {
	requester      policystore.Requester
	links          []policy.Envelope
	key            policy.TerminalKey
	grant, account string
}

// terminalStore answers what may end an open terminal (policystore.Store).
type terminalStore interface {
	TerminalKeyLive(time.Time, policy.TerminalKey) error
	ReplayChain([]policy.Envelope) error
}

// live reports whether the keys behind the login and the chain that proved them still count.
func (l terminalLogin) live(store terminalStore, now time.Time) bool {
	return store.TerminalKeyLive(now, l.key) == nil && store.ReplayChain(l.links) == nil
}

type terminalVerifier func(policy.RequesterProof, []byte, time.Time) (policystore.Requester, policy.TerminalKey, error)

// The edge has already verified BrowserHello and rewritten the header. Verify
// its claim independently against the terminal proof and Noise initiator.
func acceptTerminal(ctx context.Context, wire net.Conn, local noise.Keypair, machine string, verify terminalVerifier, allowed func(terminalLogin) bool) (net.Conn, terminalLogin, error) {
	stream, ok := wire.(noise.Stream)
	if !ok || len(local.Private) != noise.KeySize || len(local.Public) != noise.KeySize || machine == "" {
		return nil, terminalLogin{}, errSSH
	}
	stop := context.AfterFunc(ctx, func() { _ = wire.Close() })
	defer stop()
	if err := wire.SetDeadline(time.Now().Add(clientstream.OpenTimeout)); err != nil {
		return nil, terminalLogin{}, err
	}
	h, err := clientstream.ReadHeader(wire)
	if err != nil {
		return nil, terminalLogin{}, err
	}
	user, device := h.GetRequester().GetUserId(), h.GetRequester().GetDeviceKeyId()
	grant, account := h.GetGrantId(), h.GetSshAccount()
	if user == "" || device == "" || grant == "" || !policy.ValidAccount(account) ||
		!proto.Equal(h, clientstream.NewSSHHeader(user, device, "", grant, account)) {
		return nil, terminalLogin{}, errSSH
	}
	proof, err := clientstream.ReadRequesterProof(wire)
	if err != nil || proof.Terminal == nil {
		return nil, terminalLogin{}, errSSH
	}
	prologue, err := clientstream.Prologue(h)
	if err != nil {
		return nil, terminalLogin{}, err
	}
	var login terminalLogin
	secure, err := noise.Respond(ctx, stream, local, prologue, func(static []byte) error {
		req, key, e := verify(proof, static, time.Now())
		if e != nil || req.Machine || req.RootKeyID == "" || req.UserID != user || req.DeviceKeyID != device ||
			key.Key.ID != device || key.UserID != user || key.MachineID != machine {
			return errSSH
		}
		login = terminalLogin{requester: req, links: proof.Links, key: key, grant: grant, account: account}
		if !allowed(login) {
			return errSSH
		}
		return nil
	})
	if err != nil {
		return nil, terminalLogin{}, err
	}
	return terminalConn{Conn: secure, wire: wire}, login, nil
}

func (s *OwnerSSH) serveTerminal(g *generation, conn net.Conn, r *remote, key noise.Keypair) error {
	defer conn.Close()
	if r == nil || r.peer.Kind != "web-terminal" || s.Store == nil || s.Tunnels == nil {
		return errSSH
	}
	gate := SSHGate{Node: g.stack.node}
	source := sshEndpoint(conn.RemoteAddr())
	dst := g.stack.Binding()
	if source.Port() == 0 || source.Addr() != r.peer.Binding.Address() || !gate.attached(source.Addr(), r, time.Now()) ||
		sshEndpoint(conn.LocalAddr()) != netip.AddrPortFrom(dst.Address(), clientstream.SSHPort) {
		return errSSH
	}

	// The mesh grant admits the edge only. The browser must separately
	// hold the exact certificate grant and login on this machine.
	sshGate := sshd.Gate{Policy: s.Store}
	allowed := func(l terminalLogin) bool {
		now := time.Now()
		if !gate.attached(source.Addr(), r, now) || !l.live(s.Store, now) {
			return false
		}
		target := g.activity.Target()
		q := authz.Packet{Source: source.Addr(), Key: r.peer.Binding.PublicKey(), Protocol: "TCP", Port: clientstream.SSHPort, Account: l.account, ConnectCertificate: true}
		if target.Machine() != dst.Node() || !target.Authorize(r.peer, q, now) ||
			sshGate.Allow(now, s.Store.Refresh(l.requester), l.grant, l.account) != nil {
			return false
		}
		idx, err := sshd.BuildIndex(s.Store, now)
		if err != nil || idx.MachineID != dst.Node() {
			return false
		}
		req := l.requester
		carrier := sshd.Carrier{Entry: sshd.TunnelEntry{UserID: req.UserID, DeviceKeyID: req.DeviceKeyID, RootKeyID: req.RootKeyID, GrantID: l.grant, Account: l.account}}
		_, reason := sshd.Decide(idx, req.UserID+":"+l.grant+":"+req.DeviceKeyID, l.account, now, carrier)
		return reason == sshd.ReasonActive
	}
	secure, login, err := acceptTerminal(g.ctx, conn, key, dst.Node(), s.Store.VerifyTerminalRequester, allowed)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithDeadline(g.ctx, login.key.ExpiresAt)
	defer cancel()
	return watchSSH(ctx, r.link.done, func() bool { return allowed(login) }, secure, func(client, server netip.AddrPort) (func(), error) {
		if !allowed(login) {
			return nil, errSSH
		}
		err := s.Tunnels.Open(client, server, login.requester, login.grant, login.account)
		return func() { s.Tunnels.Close(client) }, err
	})
}
