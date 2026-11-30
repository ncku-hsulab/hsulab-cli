//go:build darwin || linux

package localapi

// SocketPath is the local API socket on macOS and Linux.
const SocketPath = "/var/run/hsulabd.sock"
