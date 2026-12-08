package forward

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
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
	// ID). An error refuses the stream; it never carries peer-supplied text.
	Allow(now time.Time, req policystore.Requester, grantID string) error
	// Port is the local sshd port the tunnel is spliced to.
	Port() int
}

// errSSHDisabled refuses SSH streams when no gate is configured on this machine.
var errSSHDisabled = errors.New("ssh_disabled")

// OpenSSHStream opens a KIND_SSH stream on sess toward machineID, proves the requester with self
// (chain proof and Noise key) and returns the Noise connection to the machine's sshd. It is the
// client half of the SSH path: the daemon uses it through ConnectSSH, and `hsulab ssh proxy` uses
// it directly when no daemon runs. grantID is "owner" for the owner's own machines, or the grant
// ID named in the access view. targetNoise is the machine's pinned X25519 key.
func OpenSSHStream(ctx context.Context, sess transport.Session, self Self, machineID, grantID string, targetNoise []byte) (*noise.Conn, error) {
	if len(self.Proof) == 0 {
		return nil, errors.New("forward: this device has no chain proof")
	}
	if len(targetNoise) == 0 {
		return nil, fmt.Errorf("%w: %s", errNoKey, machineID)
	}
	st, err := sess.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	hdr := clientstream.NewSSHHeader(self.UserID, self.DeviceKeyID, machineID, grantID)
	if err := clientstream.WriteHeader(st, hdr); err != nil {
		_ = st.Close()
		return nil, err
	}
	if err := clientstream.WriteProof(st, self.Proof); err != nil {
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

// ConnectSSH implements localapi.ConnectBackend: it opens an SSH tunnel to the named machine from
// the access view and returns the connection for the local `hsulab ssh proxy` to splice. The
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
	conn, err := OpenSSHStream(ctx, sess, self, mc.ID, mc.GrantID, mc.NoiseKey)
	if err != nil {
		return nil, &sshRefused{code: "tunnel_refused", err: err}
	}
	cs := &clientSSH{machineID: mc.ID, grantID: mc.GrantID, noise: append([]byte(nil), mc.NoiseKey...), conn: conn}
	m.trackClientSSH(cs)
	return &trackedSSH{ReadWriteCloser: conn, m: m, cs: cs}, nil
}

// clientSSH is an SSH tunnel this daemon opened for `hsulab ssh proxy`. When the access view stops granting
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
// its grant or pinned Noise key changed. This is the pushed reduction the `hsulab ssh proxy` waits for.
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
func (m *Manager) serveSSH(ctx context.Context, st transport.Stream, hdr *controlv1.StreamHeader, proof policy.RequesterProof, prologue []byte) {
	if m.cfg.SSH == nil {
		m.cfg.Log.Info("ssh refused", "reason", errSSHDisabled.Error())
		_ = st.Close()
		return
	}
	grantID := hdr.GetGrantId()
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
		if err := m.cfg.SSH.Allow(now, req, grantID); err != nil {
			return err
		}
		requester, terminal = req, key
		return nil
	}
	conn, err := noise.Respond(ctx, st, m.self().Noise, prologue, authorize)
	if err != nil {
		m.cfg.Log.Info("ssh rejected", "reason", rejectReason(err), "terminal", proof.Terminal != nil)
		_ = st.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	local, err := m.dialFn(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(m.cfg.SSH.Port())))
	if err != nil {
		m.cfg.Log.Info("sshd not listening")
		_ = conn.Close()
		return
	}
	target := policystore.Target{GrantID: grantID}
	sp := &splice{req: requester, target: target, local: local, peer: conn, kind: policystore.KindSSH, terminal: terminal}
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

// recheckSSH reports whether an SSH splice may stay open: the gate still allows it and, for a browser
// terminal, its key has not expired or been revoked. req is the splice's requester recomputed as of now.
func (m *Manager) recheckSSH(now time.Time, sp *splice, req policystore.Requester) bool {
	if m.cfg.SSH == nil {
		return false
	}
	if sp.terminal != nil && m.cfg.Policy.TerminalKeyLive(now, *sp.terminal) != nil {
		return false
	}
	return m.cfg.SSH.Allow(now, req, sp.target.GrantID) == nil
}
