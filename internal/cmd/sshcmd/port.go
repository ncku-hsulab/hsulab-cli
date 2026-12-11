package sshcmd

import (
	"context"
	"errors"
	"net"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/forward"
)

// PortTunnel opens `hsulab connect port` forwards with this computer's device key, through its own relay session,
// as `hsulab connect ssh` does. hsulabd's machine key reaches declared services only, so any port needs this path.
type PortTunnel struct {
	deps ProxyDeps
}

// NewPortTunnel wires the real Connect, relay and device key.
func NewPortTunnel(f *cmdutil.Factory) (PortTunnel, error) {
	e, err := productionEnv(f)
	if err != nil {
		return PortTunnel{}, err
	}
	return PortTunnel{deps: e.proxyDeps()}, nil
}

// HasDevice reports whether this computer has a device key for the signed-in Portal.
func (p PortTunnel) HasDevice() bool {
	if p.deps.Device == nil {
		return false
	}
	_, err := p.deps.Device()
	return err == nil
}

// ServeAdminService carries every connection accepted on ln to a service machine publishes, as a Portal
// administrator (grant "admin", PROTOCOL.md 12.28), until ctx ends. listen opens the local listener once the
// service's port is known. The owner must let administrators reach the machine's services; the machine checks it
// again, and checks that the caller is a current administrator.
func (p PortTunnel) ServeAdminService(ctx context.Context, machine, service string, listen func(port int) (net.Listener, error), refused func(error)) error {
	if p.deps.Remote == nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "device_not_ready", Message: msg.T("pf_device_not_ready")}
	}
	m, err := p.deps.Remote.Resolve(ctx, machine)
	if err != nil {
		return err
	}
	if !m.AdminForward {
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "admin_forward_off", Message: msg.T("admin_forward_off", m.Name)}
	}
	svc, ok := PublishedService{}, false
	for _, s := range m.Services {
		if s.Name == service {
			svc, ok = s, true
		}
	}
	if !ok {
		return &clierr.Error{Exit: clierr.ExitNotFound, Code: "service_not_published", Message: msg.T("service_not_published", service, m.Name)}
	}
	if svc.Protocol != "" && svc.Protocol != "tcp" {
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "service_not_tcp", Message: msg.T("service_not_tcp", service)}
	}
	if len(m.NoiseKey) == 0 {
		return &clierr.Error{Exit: clierr.ExitError, Code: "machine_key_unknown", Message: msg.T("tunnel_refused", m.Name)}
	}
	sess, self, err := p.deps.dialDirect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	ln, err := listen(svc.Port)
	if err != nil {
		return err
	}
	return forward.ServeService(ctx, sess, self, m.ID, "admin", svc.Name, svc.Port, m.NoiseKey, ln, refused)
}

// ErrRelayEnded means the relay session that carried a port tunnel ended. The caller reconnects.
var ErrRelayEnded = errors.New("relay session ended")

// Serve carries every connection accepted on the listener that listen opens to port on the named machine, which must be
// the person's own. listen runs once the relay session is up, so a port is only bound while it can be served. Serve
// returns nil when ctx ends, and ErrRelayEnded (or the reason it could not start) when the relay session ends first, so
// a caller can reconnect. ready runs after the listener is open and before any connection is carried; refused gets each
// connection the machine refuses, which are closed.
func (p PortTunnel) Serve(ctx context.Context, machine string, port int, listen func(context.Context) (net.Listener, error), ready func(), refused func(error)) error {
	if p.deps.Remote == nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "device_not_ready", Message: msg.T("pf_device_not_ready")}
	}
	m, err := p.deps.Remote.Resolve(ctx, machine)
	if err != nil {
		return err
	}
	if !m.Mine {
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_owner", Message: msg.T("port_owner_only")}
	}
	if len(m.NoiseKey) == 0 {
		return &clierr.Error{Exit: clierr.ExitError, Code: "machine_key_unknown", Message: msg.T("tunnel_refused", m.Name)}
	}
	sess, self, err := p.deps.dialDirect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	ln, err := listen(ctx)
	if err != nil {
		return err
	}
	if ready != nil {
		ready()
	}
	serveCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		select {
		case <-sess.Done():
			stop()
		case <-serveCtx.Done():
		}
	}()
	if err := forward.ServePort(serveCtx, sess, self, m.ID, port, m.NoiseKey, ln, refused); err != nil {
		return err
	}
	if ctx.Err() == nil {
		return ErrRelayEnded
	}
	return nil
}
