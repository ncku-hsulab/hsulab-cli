//go:build !connect2

package sshcmd

import "context"

const requiresMesh = false

// HostSuffix is the suffix used by the managed SSH configuration.
const HostSuffix = ".ssh.hsulab.internal"

func productionProxy(ctx context.Context, d ProxyDeps, host, port, account string) error {
	return Proxy(ctx, d, host, port, account)
}
