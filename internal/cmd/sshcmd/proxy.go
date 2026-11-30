package sshcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/forward"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// ProxyDeps are what `hsulab ssh proxy` needs. The daemon path needs only Endpoint; the direct
// path also needs the Remote, the device identity and the relay.
type ProxyDeps struct {
	Endpoint string
	Remote   Remote
	Device   func() (Device, error)
	Dialer   transport.Dialer
	Relay    transport.Target
	Now      func() time.Time
	Stdin    io.Reader
	Stdout   io.Writer
	// Stderr receives warnings. KnownHosts is the managed known_hosts file the host keys go into.
	Stderr     io.Writer
	KnownHosts string
	// PortalOrigin is the configured Portal, where the account confirmation page lives.
	PortalOrigin string
}

// Proxy is the ProxyCommand: it connects stdin and stdout to the machine's sshd through HsuLab
// Connect. It uses the local hsulabd when one runs (its identity is the machine's); otherwise it
// dials the relay with this computer's device key. Port is ssh's %p and must be 22.
//
// account is the login name ssh asks for (%r). When a Portal-certificate login names a missing
// account the person is mapped to, the shared-server confirmation runs first.
func Proxy(ctx context.Context, d ProxyDeps, host, port, account string) error {
	if port != "22" {
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "ssh_port_unsupported", Message: "HsuLab machines serve SSH on port 22"}
	}
	name, ok := MachineName(host)
	if !ok {
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "ssh_host_invalid", Message: "the host must be <machine>.ssh.hsulab.internal"}
	}
	// ssh checks the host key after the transport is up, so the verified keys can be written here.
	// A failure is reported, not hidden: without a pinned key ssh refuses the host, as it should.
	if err := d.trustHost(ctx, host, name); err != nil && d.Stderr != nil {
		_, _ = fmt.Fprintln(d.Stderr, "hsulab ssh: host keys not updated:", err)
	}
	if account != "" {
		if err := d.ensureAccount(ctx, name, account); err != nil {
			return err
		}
	}
	conn, br, err := localapi.DialSSHProxy(ctx, d.Endpoint, name)
	if err == nil {
		defer func() { _ = conn.Close() }()
		splice(ctx, d.Stdin, d.Stdout, br, conn, func() { closeWriteOf(conn) }, func() { _ = conn.Close() })
		return tunnelEnded(d.Stdout)
	}
	var problem *localapi.Problem
	if errors.As(err, &problem) {
		return &clierr.Error{Exit: clierr.ExitError, Code: problem.Code, Message: problem.Message}
	}
	// No daemon answers on the socket: dial the relay directly with this computer's device key.
	return d.direct(ctx, name)
}

// ensureAccount creates the mapped account when it is missing and the owner allows it. A lookup
// failure does not block the login: ssh then reports the real problem.
func (d ProxyDeps) ensureAccount(ctx context.Context, name, account string) error {
	remote, ok := d.Remote.(AccountRemote)
	if !ok {
		return nil
	}
	m, err := d.Remote.Resolve(ctx, name)
	if err != nil {
		return nil //nolint:nilerr // ssh reports the machine problem itself
	}
	need, err := needsAccount(ctx, remote, m, account)
	if err != nil || !need {
		return nil //nolint:nilerr // only a missing, mapped account needs the confirmation
	}
	return requestAccountCreation(ctx, d.Stderr, remote, d.PortalOrigin, m, account)
}

// trustHost records the machine's host keys in the managed known_hosts after checking the signed
// host-keys document against the machine key. Nothing unverified is written.
func (d ProxyDeps) trustHost(ctx context.Context, host, name string) error {
	if d.Remote == nil || d.KnownHosts == "" {
		return errors.New("no known_hosts file configured")
	}
	m, err := d.Remote.Resolve(ctx, name)
	if err != nil {
		return err
	}
	doc, err := d.Remote.HostKeys(ctx, m.ID)
	if err != nil {
		return err
	}
	keys, err := VerifyHostKeys(doc, m.ID, m.MachineKey, m.GenesisKeyID)
	if err != nil {
		return err
	}
	existing, err := os.ReadFile(d.KnownHosts)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return WriteFileAtomic(d.KnownHosts, RenderKnownHosts(existing, host, keys), 0o600)
}

// direct opens the tunnel without the daemon.
func (d ProxyDeps) direct(ctx context.Context, name string) error {
	if d.Remote == nil || d.Device == nil || d.Dialer == nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "daemon_unavailable", Message: "hsulabd is not running and no direct path is configured"}
	}
	m, err := d.Remote.Resolve(ctx, name)
	if err != nil {
		return err
	}
	if m.GrantID == "" {
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "grant_unknown", Message: "no access to " + name}
	}
	dev, err := d.Device()
	if err != nil {
		return err
	}
	userID, links, err := d.Remote.Chain(ctx, dev.KeyID())
	if err != nil {
		return err
	}
	tlsConf, err := dev.TLSConfig(d.Now())
	if err != nil {
		return err
	}
	sess, err := d.Dialer.Dial(ctx, d.Relay, transport.DialOptions{TLSConfig: tlsConf})
	if err != nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "relay_unreachable", Message: "the HsuLab relay could not be reached", Err: err}
	}
	defer func() { _ = sess.Close() }()
	if err := relayHello(ctx, sess); err != nil {
		debugf("hsulab ssh proxy: relay hello: %v", err)
		return &clierr.Error{Exit: clierr.ExitError, Code: "relay_unreachable", Message: "the HsuLab relay did not admit this computer", Err: err}
	}
	self := forward.Self{UserID: userID, DeviceKeyID: dev.KeyID(), Noise: dev.Noise(), Proof: links}
	conn, err := forward.OpenSSHStream(ctx, sess, self, m.ID, m.GrantID, m.NoiseKey)
	if err != nil {
		debugf("hsulab ssh proxy: direct tunnel: %v", err)
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "tunnel_refused", Message: fmt.Sprintf("the tunnel to %s was refused", name), Err: err}
	}
	defer func() { _ = conn.Close() }()
	splice(ctx, d.Stdin, d.Stdout, conn, conn, func() { _ = conn.CloseWrite() }, func() { _ = conn.Close() })
	return tunnelEnded(d.Stdout)
}

// tunnelEnded finishes the proxy when its data stream has closed or reset, whether the target ended the
// session, a reduction cut it, or the relay dropped it. stdout is closed first, so ssh reads end of file at
// once; the exit is non-zero and silent.
func tunnelEnded(stdout io.Writer) error {
	if c, ok := stdout.(io.Closer); ok {
		_ = c.Close()
	}
	return clierr.ErrSilent
}

// splice copies stdin to the connection and the connection to stdout. It returns when the
// connection side ends; the stdin copy is not waited for, because ssh closes stdin when it exits.
func splice(ctx context.Context, stdin io.Reader, stdout io.Writer, rd io.Reader, wr io.Writer, halfClose, closeAll func()) {
	go func() {
		_, _ = io.Copy(wr, stdin)
		halfClose()
	}()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(stdout, rd)
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
	closeAll()
}

// closeWriteOf half-closes a connection when it supports that.
func closeWriteOf(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
