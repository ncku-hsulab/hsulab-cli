package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/ncku-hsulab/hsulab-connect/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// SSHPort is the sshd port every HsuLab machine serves SSH on. SSH tunnels always end here.
const SSHPort = 22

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
	hdr := &controlv1.StreamHeader{
		Kind:            controlv1.StreamHeader_KIND_SSH,
		Port:            SSHPort,
		Requester:       &controlv1.Requester{UserId: self.UserID, DeviceKeyId: self.DeviceKeyID},
		GrantId:         grantID,
		TargetMachineId: machineID,
	}
	if err := WriteHeader(st, hdr); err != nil {
		_ = st.Close()
		return nil, err
	}
	if err := WriteProof(st, self.Proof); err != nil {
		_ = st.Close()
		return nil, err
	}
	prologue, err := Prologue(hdr)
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
	return conn, nil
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
// rules, with the SSHGate deciding and the local sshd as the only destination.
func (m *Manager) serveSSH(ctx context.Context, st transport.Stream, hdr *controlv1.StreamHeader, proof []policy.Envelope, prologue []byte) {
	if m.cfg.SSH == nil {
		m.cfg.Log.Info("ssh refused", "reason", errSSHDisabled.Error())
		_ = st.Close()
		return
	}
	grantID := hdr.GetGrantId()
	var requester policystore.Requester
	authorize := func(static []byte) error {
		req, err := m.cfg.Policy.VerifyRequester(proof, static)
		if err != nil {
			return err
		}
		claimed := hdr.GetRequester()
		if claimed == nil || req.DeviceKeyID != claimed.GetDeviceKeyId() || req.UserID != claimed.GetUserId() {
			return errors.New("requester does not match the chain proof")
		}
		if err := m.cfg.SSH.Allow(m.nowFunc(), req, grantID); err != nil {
			return err
		}
		requester = req
		return nil
	}
	conn, err := noise.Respond(ctx, st, m.self().Noise, prologue, authorize)
	if err != nil {
		m.cfg.Log.Info("ssh rejected", "reason", rejectReason(err))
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
	sp := &splice{req: requester, target: target, local: local, peer: conn, kind: policystore.KindSSH}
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
	spliceDuplex(asDuplex(local), conn)
	sp.kill()
}

// recheckSSH closes an SSH splice when the gate no longer allows it.
func (m *Manager) recheckSSH(sp *splice) bool {
	if m.cfg.SSH == nil {
		return false
	}
	return m.cfg.SSH.Allow(m.nowFunc(), sp.req, sp.target.GrantID) == nil
}
