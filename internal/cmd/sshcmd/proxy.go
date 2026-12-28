package sshcmd

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/forward"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// ProxyDeps are what `hsulab connect ssh proxy` needs. The daemon path needs only Endpoint; the direct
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
	// Stderr receives the explanations. KnownHosts is the managed known_hosts file the host keys go into.
	Stderr     io.Writer
	KnownHosts string
	// PortalOrigin is the configured Portal (machine pages, the account confirmation page).
	PortalOrigin string
	// Keys are the managed key and certificates.
	Keys Keys
	// Local describes this computer; DialLocalSSHD connects to its sshd.
	Local         func(ctx context.Context) Local
	DialLocalSSHD func(ctx context.Context) (net.Conn, error)
}

// Proxy is the ProxyCommand: it connects stdin and stdout to the machine's sshd. It runs the preflight
// first, so a problem is explained in one line before ssh's own "Connection closed". Then it picks the
// route: the machine's own sshd when the target is this computer, the relay directly with this computer's
// device key (the certificate is bound to it), or the local hsulabd on a computer without one. Port is ssh's %p
// and must be 22.
//
// account is the login name ssh asks for (%r). When a Portal-certificate login names a missing
// account the person is mapped to, the shared-server confirmation runs first.
func Proxy(ctx context.Context, d ProxyDeps, host, port, account string) error {
	if port != "22" {
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "ssh_port_unsupported", Message: msg.T("port_22")}
	}
	name, ok := MachineName(host)
	if !ok {
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "ssh_host_invalid", Message: msg.T("bad_host")}
	}
	route, m, err := d.prepare(ctx, host, account)
	if err != nil {
		return err
	}
	if account != "" && m.ID != "" {
		if err := d.ensureAccount(ctx, m, account); err != nil {
			return err
		}
	}
	switch route {
	case RouteLocal:
		return d.toLocalSSHD(ctx)
	case RouteDirect:
		return d.direct(ctx, m, host, account)
	}
	if account == "" {
		return &clierr.Error{Exit: clierr.ExitError, Code: "login_required", Message: msg.T("login_required", name)}
	}
	conn, br, err := localapi.DialSSHProxy(ctx, d.Endpoint, name, account)
	if err == nil {
		defer func() { _ = conn.Close() }()
		return d.spliceTunnel(ctx, m, br, conn, func() { closeWriteOf(conn) }, func() { _ = conn.Close() })
	}
	var problem *localapi.Problem
	if errors.As(err, &problem) {
		return daemonRefusal(problem, name)
	}
	// No daemon answers on the socket: dial the relay directly with this computer's device key.
	if m.ID == "" {
		return &clierr.Error{Exit: clierr.ExitError, Code: "daemon_unavailable", Message: msg.T("daemon_unavailable")}
	}
	return d.direct(ctx, m, host, account)
}

// prepare runs the preflight: it pins the verified host keys, gets or renews the certificate, and
// returns the route. A failure that ssh could not get past is returned; one that only concerns
// certificate logins is printed, and the login goes on with the person's own keys.
func (d ProxyDeps) prepare(ctx context.Context, host, account string) (string, Machine, error) {
	var local Local
	if d.Local != nil {
		local = d.Local(ctx)
	}
	if d.Remote == nil {
		return RouteDaemon, Machine{}, nil
	}
	now := d.Now
	if now == nil {
		now = time.Now
	}
	pf := Preflight{
		Remote: d.Remote, Keys: d.Keys, KnownHosts: d.KnownHosts, PortalOrigin: d.PortalOrigin,
		Local: local, Now: now, Fix: d.Keys.Dir != "",
	}
	rep, m := pf.Run(ctx, host, account)
	for _, c := range rep.Checks {
		switch {
		case c.Name == "machine" && c.State == StateWarn && !pinned(d.KnownHosts, host):
			// Connect could not be read and ssh has no pinned key for the host: nothing would get past
			// ssh's host-key check, so this is the one line to show.
			return "", m, &clierr.Error{Exit: exitFor(c.Code), Code: c.Code, Message: c.Message}
		case c.State == StateFail && (c.Name == "certificate" || c.Code == "account_not_allowed"):
			warn(d.Stderr, c)
		case c.State == StateFail:
			return "", m, &clierr.Error{Exit: exitFor(c.Code), Code: c.Code, Message: c.Message}
		case c.State == StateWarn && c.Code != codePortalCertOff:
			warn(d.Stderr, c)
		}
	}
	if m.ID == "" {
		// Connect could not be read (network): hsulabd may still reach the machine by name.
		return RouteDaemon, m, nil
	}
	return rep.Route, m, nil
}

// exitFor maps a preflight code to the CLI's exit codes.
func exitFor(code string) clierr.ExitCode {
	switch code {
	case "not_logged_in":
		return clierr.ExitAuth
	case "ssh_not_granted", "ssh_disabled", "machine_disabled", "account_missing":
		return clierr.ExitForbidden
	case "not_found", "http_404":
		return clierr.ExitNotFound
	case "rate_limited":
		return clierr.ExitRateLimited
	}
	return clierr.ExitError
}

// daemonRefusal explains a local hsulabd that could not open the tunnel.
func daemonRefusal(p *localapi.Problem, name string) error {
	switch p.Code {
	case "mesh_owner_required":
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: p.Code, Message: msg.T("mesh_owner_required")}
	case "not_connected":
		return &clierr.Error{Exit: clierr.ExitError, Code: p.Code, Message: msg.T("daemon_offline")}
	case "machine_unknown":
		return &clierr.Error{Exit: clierr.ExitError, Code: p.Code, Message: msg.T("daemon_machine_unknown", name)}
	}
	return &clierr.Error{Exit: clierr.ExitError, Code: p.Code, Message: msg.T("pf_daemon_refused", name)}
}

// toLocalSSHD connects to this computer's own sshd: the person is logging in to the machine they are on.
// ssh checks the host key against the signed host-keys document as for any other machine, and sshd
// checks the certificate against the policy index, so nothing is trusted that a tunnel would not check.
func (d ProxyDeps) toLocalSSHD(ctx context.Context) error {
	dial := d.DialLocalSSHD
	if dial == nil {
		dial = dialLocalSSHD
	}
	conn, err := dial(ctx)
	if err != nil {
		goos := ""
		if d.Local != nil {
			goos = d.Local(ctx).GOOS
		}
		return &clierr.Error{Exit: clierr.ExitError, Code: "sshd_not_running", Message: sshdOffMessage(goos, ""), Err: err}
	}
	defer func() { _ = conn.Close() }()
	return d.spliceTunnel(ctx, Machine{}, conn, conn, func() { closeWriteOf(conn) }, func() { _ = conn.Close() })
}

// ensureAccount creates the mapped account when it is missing and the owner allows it. A lookup
// failure does not block the login: ssh then reports the real problem.
func (d ProxyDeps) ensureAccount(ctx context.Context, m Machine, account string) error {
	remote, ok := d.Remote.(AccountRemote)
	if !ok {
		return nil
	}
	need, err := needsAccount(ctx, remote, m, account)
	if err != nil || !need {
		return nil //nolint:nilerr // only a missing, mapped account needs the confirmation
	}
	return requestAccountCreation(ctx, d.Stderr, remote, d.PortalOrigin, m, account)
}

// direct opens the tunnel without the daemon, bound to the login account (PROTOCOL.md 12.28): an administrator's
// root login ends exactly when root is closed. With a certificate for host and account on disk, the tunnel names the
// source the certificate was issued from.
func (d ProxyDeps) direct(ctx context.Context, m Machine, host, account string) error {
	if d.Remote == nil || d.Device == nil || d.Dialer == nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "daemon_unavailable", Message: msg.T("daemon_unavailable")}
	}
	if account == "" {
		return &clierr.Error{Exit: clierr.ExitError, Code: "login_required", Message: msg.T("login_required", m.Name)}
	}
	grantID := m.GrantID
	now := d.Now
	if now == nil {
		now = time.Now
	}
	if c := d.Keys.StoredCert(host, account, now()); c != nil {
		if g := CertSource(c.KeyId); g != "" {
			grantID = g
		}
	}
	if grantID == "" {
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "grant_unknown", Message: msg.T("no_access", m.Name)}
	}
	sess, self, err := d.dialDirect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	conn, err := forward.OpenSSHStream(ctx, sess, self, m.ID, grantID, account, m.NoiseKey)
	if err != nil {
		debugf("hsulab connect ssh proxy: direct tunnel: %v", err)
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "tunnel_refused", Message: msg.T("tunnel_refused", m.Name), Err: err}
	}
	defer func() { _ = conn.Close() }()
	return d.spliceTunnel(ctx, m, conn, conn, func() { _ = conn.CloseWrite() }, func() { _ = conn.Close() })
}

// dialDirect opens a relay session with this computer's device key and returns it with the device's identity.
func (d ProxyDeps) dialDirect(ctx context.Context) (transport.Session, forward.Self, error) {
	if d.Remote == nil || d.Device == nil || d.Dialer == nil {
		return nil, forward.Self{}, &clierr.Error{Exit: clierr.ExitError, Code: "daemon_unavailable", Message: msg.T("daemon_unavailable")}
	}
	dev, err := d.Device()
	if err != nil {
		return nil, forward.Self{}, &clierr.Error{Exit: clierr.ExitError, Code: "device_not_ready", Message: msg.T("pf_device_not_ready"), Err: err}
	}
	userID, links, err := d.Remote.Chain(ctx, dev.KeyID())
	if err != nil {
		return nil, forward.Self{}, &clierr.Error{Exit: clierr.ExitError, Code: "device_not_ready", Message: msg.T("pf_device_not_ready"), Err: err}
	}
	now := d.Now
	if now == nil {
		now = time.Now
	}
	tlsConf, err := dev.TLSConfig(now())
	if err != nil {
		return nil, forward.Self{}, err
	}
	sess, err := d.Dialer.Dial(ctx, d.Relay, transport.DialOptions{TLSConfig: tlsConf})
	if err != nil {
		return nil, forward.Self{}, &clierr.Error{Exit: clierr.ExitError, Code: "relay_unreachable", Message: msg.T("relay_unreachable"), Err: err}
	}
	if err := relayHello(ctx, sess); err != nil {
		_ = sess.Close()
		debugf("hsulab connect ssh proxy: relay hello: %v", err)
		return nil, forward.Self{}, &clierr.Error{Exit: clierr.ExitError, Code: "relay_unreachable", Message: msg.T("relay_refused"), Err: err}
	}
	return sess, forward.Self{UserID: userID, DeviceKeyID: dev.KeyID(), Noise: dev.Noise(), Proof: links}, nil
}

// spliceTunnel carries the session. When the tunnel ends before sshd sent a single byte, the machine
// accepted the tunnel but its sshd did not answer: that is explained, not left to ssh's bare
// "Connection closed".
func (d ProxyDeps) spliceTunnel(ctx context.Context, m Machine, rd io.Reader, wr io.Writer, halfClose, closeAll func()) error {
	counted := &countingReader{r: rd}
	splice(ctx, d.Stdin, d.Stdout, counted, wr, halfClose, closeAll)
	err := tunnelEnded(d.Stdout)
	if counted.n.Load() == 0 && ctx.Err() == nil {
		message := msg.T("pf_sshd_no_answer", m.Name)
		if m.Name != "" {
			message += ". " + sshdOffMessage(strings.ToLower(m.OS), m.Name)
		}
		return &clierr.Error{Exit: clierr.ExitError, Code: "sshd_no_answer", Message: message}
	}
	return err
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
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
