package sshcmd

import (
	"context"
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
	sess, self, _, err := p.deps.dialDirect(ctx)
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

// Serve carries every connection accepted on ln to port on the named machine, which must be the person's own,
// until ctx ends. A connection the machine refuses is reported to refused and closed.
func (p PortTunnel) Serve(ctx context.Context, machine string, port int, ln net.Listener, refused func(error)) error {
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
	sess, self, _, err := p.deps.dialDirect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()
	return forward.ServePort(ctx, sess, self, m.ID, port, m.NoiseKey, ln, refused)
}
