package forward

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// SSHPort is the sshd port every HsuLab machine serves SSH on. SSH tunnels always end here.
const SSHPort = clientstream.SSHPort

// SSHGate decides SSH tunnels on the target side (PROTOCOL section 8.7). The sshd package
// implements it. It checks the grant named in the StreamHeader against the verified policy and
// the reduction overlay, and it names the local sshd port. A nil gate refuses every SSH stream.
type SSHGate interface {
	// Allow decides whether req may open an SSH tunnel under grantID ("owner", "admin" or a grant
	// ID), bound to account (StreamHeader.ssh_account; empty for clients before v0.20.0). An error refuses
	// the stream; it never carries peer-supplied text.
	Allow(now time.Time, req policystore.Requester, grantID, account string) error
	// Accounts lists the accounts req may log in as under grantID now (nil for the owner). An unbound tunnel
	// records it at open; a recheck closes the tunnel when any of them is gone (PROTOCOL.md 12.28).
	Accounts(now time.Time, req policystore.Requester, grantID string) []string
	// Port is the local sshd port the tunnel is spliced to.
	Port() int
}

// SSHTunnelTable records the SSH tunnels open toward sshd (H3). The sshd package implements it. Open
// receives hsulabd's local endpoint toward sshd (client), the endpoint dialed (server) and the requester
// the tunnel was verified for; Close forgets that client endpoint.
type SSHTunnelTable interface {
	Open(client, server netip.AddrPort, req policystore.Requester, grantID, account string) error
	Close(client netip.AddrPort)
}

// errSSHDisabled refuses SSH streams when no gate is configured on this machine.
var errSSHDisabled = errors.New("ssh_disabled")

// OpenSSHStream opens a KIND_SSH stream on sess toward machineID, proves the requester with self
// (chain proof and Noise key) and returns the Noise connection to the machine's sshd. It is the
// client half of the SSH path: the daemon uses it through ConnectSSH, and `hsulab connect ssh proxy` uses
// it directly when no daemon runs. grantID is "owner" for the owner's own machines, or the grant
// ID named in the access view. account binds the tunnel to one login (PROTOCOL.md 12.28); send it only to a relay
// whose Welcome says it carries it, else empty. targetNoise is the machine's pinned X25519 key.
func OpenSSHStream(ctx context.Context, sess transport.Session, self Self, machineID, grantID, account string, targetNoise []byte) (*noise.Conn, error) {
	return openStream(ctx, sess, self, clientstream.NewSSHHeader(self.UserID, self.DeviceKeyID, machineID, grantID, account), targetNoise)
}

// openStream opens a stream on sess with hdr, proves the requester with self (chain proof and Noise key) and
// returns the Noise connection to the target, whose pinned X25519 key is targetNoise.
func openStream(ctx context.Context, sess transport.Session, self Self, hdr *controlv1.StreamHeader, targetNoise []byte) (*noise.Conn, error) {
	if len(self.Proof) == 0 {
		return nil, errors.New("forward: this device has no chain proof")
	}
	if len(targetNoise) == 0 {
		return nil, fmt.Errorf("%w: %s", errNoKey, hdr.GetTargetMachineId())
	}
	st, err := sess.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	if err := clientstream.WriteHeader(st, hdr); err != nil {
		_ = st.Close()
		return nil, err
	}
	if err := clientstream.WriteRequesterProof(st, policy.RequesterProof{Links: self.Proof}); err != nil {
		_ = st.Close()
		return nil, err
	}
	prologue, err := clientstream.Prologue(hdr)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	conn, err := noise.Initiate(ctx, st, self.Noise, targetNoise, prologue)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	return conn, nil
}

// OpenPortStream opens the owner's any-port FORWARD stream to port on machineID (no service, no grant). Targets
// allow it only for an owner's device key and a policy with ownerAnyPort; a machine key is always refused.
func OpenPortStream(ctx context.Context, sess transport.Session, self Self, machineID string, port int, targetNoise []byte) (*noise.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("port %d is out of range", port)
	}
	hdr := &controlv1.StreamHeader{
		Kind:            controlv1.StreamHeader_KIND_FORWARD,
		Port:            uint32(port),
		Requester:       &controlv1.Requester{UserId: self.UserID, DeviceKeyId: self.DeviceKeyID},
		TargetMachineId: machineID,
	}
	return openStream(ctx, sess, self, hdr, targetNoise)
}

// OpenServiceStream opens a FORWARD stream to a published service of machineID under grantID (PROTOCOL.md 8.7). An
// administrator uses grantID "admin" on a machine whose signed policy lets administrators reach its services
// (adminsAllowed.tunnel, PROTOCOL.md 12.28); the target checks that, and that the service is published at port.
func OpenServiceStream(ctx context.Context, sess transport.Session, self Self, machineID, grantID, service string, port int, targetNoise []byte) (*noise.Conn, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("port %d is out of range", port)
	}
	hdr := &controlv1.StreamHeader{
		Kind:            controlv1.StreamHeader_KIND_FORWARD,
		Service:         service,
		Port:            uint32(port),
		GrantId:         grantID,
		Requester:       &controlv1.Requester{UserId: self.UserID, DeviceKeyId: self.DeviceKeyID},
		TargetMachineId: machineID,
	}
	return openStream(ctx, sess, self, hdr, targetNoise)
}

// ServeService carries every connection accepted on ln to the published service (OpenServiceStream), as ServePort.
func ServeService(ctx context.Context, sess transport.Session, self Self, machineID, grantID, service string, port int, targetNoise []byte, ln net.Listener, refused func(error)) error {
	return serveListener(ctx, ln, refused, func(ctx context.Context) (*noise.Conn, error) {
		return OpenServiceStream(ctx, sess, self, machineID, grantID, service, port, targetNoise)
	})
}

// ServePort carries every connection accepted on ln to port on machineID over sess (OpenPortStream), until ctx
// ends or ln fails. It closes ln when ctx ends. A connection the target refuses is closed and reported to refused.
func ServePort(ctx context.Context, sess transport.Session, self Self, machineID string, port int, targetNoise []byte, ln net.Listener, refused func(error)) error {
	return serveListener(ctx, ln, refused, func(ctx context.Context) (*noise.Conn, error) {
		return OpenPortStream(ctx, sess, self, machineID, port, targetNoise)
	})
}

// serveListener opens one stream with open for every connection accepted on ln and splices the two, until ctx ends
// or ln fails. It closes ln when ctx ends.
func serveListener(ctx context.Context, ln net.Listener, refused func(error), open func(context.Context) (*noise.Conn, error)) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	for {
		local, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer func() { _ = local.Close() }()
			setup, cancel := context.WithTimeout(ctx, setupTimeout)
			conn, err := open(setup)
			cancel()
			if err != nil {
				if refused != nil {
					refused(err)
				}
				return
			}
			spliceDuplex(asDuplex(local), conn)
		}()
	}
}

// ConnectSSH implements localapi.ConnectBackend: it opens an SSH tunnel to the named machine from
// the access view and returns the connection for the local `hsulab connect ssh proxy` to splice. The
// daemon's own identity (owner and machine link) is the requester.
func (m *Manager) ConnectSSH(ctx context.Context, machine string) (io.ReadWriteCloser, error) {
	mc, ok := m.machineByName(machine)
	if !ok {
		return nil, &sshRefused{code: "machine_unknown"}
	}
	self := m.self()
	sess := m.session()
	if sess == nil {
		return nil, &sshRefused{code: "not_connected"}
	}
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	conn, err := OpenSSHStream(ctx, sess, self, mc.ID, mc.GrantID, "", mc.NoiseKey)
	if err != nil {
		return nil, &sshRefused{code: "tunnel_refused", err: err}
	}
	cs := &clientSSH{machineID: mc.ID, grantID: mc.GrantID, noise: append([]byte(nil), mc.NoiseKey...), conn: conn}
	m.trackClientSSH(cs)
	return &trackedSSH{ReadWriteCloser: conn, m: m, cs: cs}, nil
}

// clientSSH is an SSH tunnel this daemon opened for `hsulab connect ssh proxy`. When the access view stops granting
// that machine under the same grant and key, the tunnel is closed at once, so the proxy ends with it.
type clientSSH struct {
	machineID string
	grantID   string
	noise     []byte
	conn      io.Closer
}

// trackedSSH is the stream handed to the local API. Closing it stops tracking; half-close is passed on.
type trackedSSH struct {
	io.ReadWriteCloser
	m  *Manager
	cs *clientSSH
}

func (t *trackedSSH) Close() error {
	t.m.untrackClientSSH(t.cs)
	return t.ReadWriteCloser.Close()
}

// CloseWrite half-closes the tunnel when the underlying stream supports it.
func (t *trackedSSH) CloseWrite() error {
	if cw, ok := t.ReadWriteCloser.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (m *Manager) trackClientSSH(cs *clientSSH) {
	m.spMu.Lock()
	defer m.spMu.Unlock()
	if m.clientTunnels == nil {
		m.clientTunnels = map[*clientSSH]struct{}{}
	}
	m.clientTunnels[cs] = struct{}{}
}

func (m *Manager) untrackClientSSH(cs *clientSSH) {
	m.spMu.Lock()
	defer m.spMu.Unlock()
	delete(m.clientTunnels, cs)
}

// dropStaleClientSSH closes the client tunnels the new access view no longer grants: the machine is gone, or
// its grant or pinned Noise key changed. This is the pushed reduction the `hsulab connect ssh proxy` waits for.
func (m *Manager) dropStaleClientSSH(machines []Machine) {
	keep := make(map[string]Machine, len(machines))
	for _, mc := range machines {
		keep[mc.ID] = mc
	}
	var stale []*clientSSH
	m.spMu.Lock()
	for cs := range m.clientTunnels {
		mc, ok := keep[cs.machineID]
		if ok && mc.GrantID == cs.grantID && bytes.Equal(mc.NoiseKey, cs.noise) {
			continue
		}
		stale = append(stale, cs)
		delete(m.clientTunnels, cs)
	}
	m.spMu.Unlock()
	for _, cs := range stale {
		m.cfg.Log.Info("ssh tunnel closed: access reduced", "machine", cs.machineID)
		_ = cs.conn.Close()
	}
}

// sshRefused is a local SSH open failure with a stable code for the CLI.
type sshRefused struct {
	code string
	err  error
}

func (e *sshRefused) Error() string {
	if e.err != nil {
		return e.code + ": " + e.err.Error()
	}
	return e.code
}

// Code is the stable code the local API returns.
func (e *sshRefused) Code() string { return e.code }

// machineByName returns the access-view machine with that name.
func (m *Manager) machineByName(name string) (Machine, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, mc := range m.access {
		if mc.Name == name {
			return mc, true
		}
	}
	return Machine{}, false
}

// serveSSH answers one KIND_SSH stream after the header and proof have been read. It is the SSH
// counterpart of the FORWARD branch in serveTarget: the same proof, Noise handshake and exact-grant
// rules, with the SSHGate deciding and the local sshd as the only destination. A v2 proof is a browser
// terminal (PROTOCOL.md 12.8): its terminal key is the requester's device key, and the stream closes at the
// key's expiresAt or when the key, its signer or the delegating Passkey is revoked.
func (m *Manager) serveSSH(ctx context.Context, st transport.Stream, hdr *controlv1.StreamHeader, proof policy.RequesterProof, prologue []byte, ready func()) {
	if m.cfg.SSH == nil {
		m.refused(slog.LevelInfo, "ssh refused", "reason", errSSHDisabled.Error())
		_ = st.Close()
		return
	}
	grantID, account := hdr.GetGrantId(), hdr.GetSshAccount()
	var (
		requester policystore.Requester
		terminal  *policy.TerminalKey
	)
	authorize := func(static []byte) error {
		now := m.nowFunc()
		var (
			req policystore.Requester
			key *policy.TerminalKey
			err error
		)
		if proof.Terminal != nil {
			var k policy.TerminalKey
			req, k, err = m.cfg.Policy.VerifyTerminalRequester(proof, static, now)
			key = &k
		} else {
			req, err = m.cfg.Policy.VerifyRequester(proof.Links, static)
		}
		if err != nil {
			return err
		}
		// The relay sets the requester from its authenticated session: the device, or for a browser the
		// terminal key it checked the hello against. It must be the key the proof proves.
		claimed := hdr.GetRequester()
		if claimed == nil || req.DeviceKeyID != claimed.GetDeviceKeyId() || req.UserID != claimed.GetUserId() {
			return errors.New("requester does not match the chain proof")
		}
		if err := m.cfg.SSH.Allow(now, req, grantID, account); err != nil {
			return err
		}
		requester, terminal = req, key
		return nil
	}
	conn, err := noise.Respond(ctx, st, m.self().Noise, prologue, authorize)
	if err != nil {
		m.refused(slog.LevelInfo, "ssh rejected", "reason", rejectReason(err), "terminal", proof.Terminal != nil)
		_ = st.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	ready()
	sshAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(m.cfg.SSH.Port()))
	local, err := m.dialFn(ctx, sshAddr)
	if err != nil {
		m.cfg.Log.Info("sshd not listening")
		_ = conn.Close()
		return
	}
	release, err := m.openTunnel(local, sshAddr, requester, grantID, account)
	if err != nil {
		m.cfg.Log.Info("ssh refused", "reason", "tunnel_not_recorded")
		_ = local.Close()
		_ = conn.Close()
		return
	}
	target := policystore.Target{GrantID: grantID, Account: account}
	sp := &splice{req: requester, target: target, local: local, peer: conn, kind: policystore.KindSSH, terminal: terminal, release: release}
	if account == "" {
		// An unbound tunnel can be logged in as any account its grant allows: remember them, so that taking any one
		// away closes it (PROTOCOL.md 12.28).
		sp.opened = m.cfg.SSH.Accounts(m.nowFunc(), requester, grantID)
	}
	if terminal == nil {
		sp.links = proof.Links
	}
	m.spMu.Lock()
	m.splices[sp] = struct{}{}
	m.spMu.Unlock()
	m.active.Add(1)
	defer func() {
		m.active.Add(-1)
		m.spMu.Lock()
		delete(m.splices, sp)
		m.spMu.Unlock()
	}()
	if terminal != nil {
		// Recheck also closes it, but only on its next tick: end the stream at expiresAt itself.
		expiry := time.AfterFunc(terminal.ExpiresAt.Sub(m.nowFunc()), func() {
			m.cfg.Log.Info("closing stream: terminal key expired", "kind", sp.kind)
			sp.kill()
		})
		defer expiry.Stop()
	}
	spliceDuplex(asDuplex(local), conn)
	sp.kill()
}

// openTunnel records an SSH tunnel in the tunnel table and returns the release that forgets it. The
// sshd connection must be TCP: its local endpoint is what sshd reports as the client. Without a table
// (none configured) there is nothing to record and nothing to release.
func (m *Manager) openTunnel(local net.Conn, sshAddr string, req policystore.Requester, grantID, account string) (func(), error) {
	if m.cfg.SSHTunnels == nil {
		return nil, nil
	}
	tcp, ok := local.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("forward: sshd connection is not TCP")
	}
	client, okC := netip.AddrFromSlice(tcp.IP)
	server, errS := netip.ParseAddrPort(sshAddr)
	if !okC || errS != nil {
		return nil, errors.New("forward: sshd endpoint unknown")
	}
	if tcp.Port <= 0 || tcp.Port > 65535 {
		return nil, errors.New("forward: sshd connection has no port")
	}
	clientEP := netip.AddrPortFrom(client.Unmap(), uint16(tcp.Port))
	if err := m.cfg.SSHTunnels.Open(clientEP, server, req, grantID, account); err != nil {
		m.cfg.SSHTunnels.Close(clientEP)
		return nil, err
	}
	return func() { m.cfg.SSHTunnels.Close(clientEP) }, nil
}

// recheckSSH returns nil when an SSH splice may stay open: the gate still allows it and, for a browser
// terminal, its key has not expired or been revoked. Otherwise it returns the stable reason. req is the
// splice's requester recomputed as of now.
func (m *Manager) recheckSSH(now time.Time, sp *splice, req policystore.Requester) error {
	if m.cfg.SSH == nil {
		return errSSHDisabled
	}
	if sp.terminal != nil {
		if err := m.cfg.Policy.TerminalKeyLive(now, *sp.terminal); err != nil {
			return errors.New(policy.CodeOf(err))
		}
	}
	if err := m.cfg.SSH.Allow(now, req, sp.target.GrantID, sp.target.Account); err != nil {
		return err
	}
	if sp.target.Account == "" && len(sp.opened) > 0 {
		still := m.cfg.SSH.Accounts(now, req, sp.target.GrantID)
		for _, acc := range sp.opened {
			if !slices.Contains(still, acc) {
				return errors.New("unbound_account_removed")
			}
		}
	}
	return nil
}
