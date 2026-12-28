//go:build connect2

package sshcmd

import (
	"context"
	"errors"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

const requiresMesh = true

// HostSuffix is the suffix used by the managed SSH configuration.
const HostSuffix = ".hsulab.internal"

// A mesh login must never downgrade to the direct relay stream or local sshd.
func productionProxy(ctx context.Context, d ProxyDeps, host, port, account string) error {
	if port != "22" {
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "ssh_port_unsupported", Message: msg.T("port_22")}
	}
	name, ok := MachineName(host)
	if !ok {
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "ssh_host_invalid", Message: msg.T("bad_host")}
	}
	if account == "" {
		return &clierr.Error{Exit: clierr.ExitError, Code: "login_required", Message: msg.T("login_required", name)}
	}
	_, m, err := d.prepare(ctx, host, account)
	if err != nil {
		return err
	}
	conn, br, err := localapi.DialMesh(ctx, d.Endpoint, name, 22)
	if err != nil {
		var problem *localapi.Problem
		if errors.As(err, &problem) {
			return daemonRefusal(problem, name)
		}
		return &clierr.Error{Exit: clierr.ExitError, Code: "local_daemon_unreachable", Message: msg.T("local_daemon_unreachable")}
	}
	defer func() { _ = conn.Close() }()
	return d.spliceTunnel(ctx, m, br, conn, func() { closeWriteOf(conn) }, func() { _ = conn.Close() })
}
