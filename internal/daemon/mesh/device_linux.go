//go:build connect2 && linux

package mesh

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// CreateLinuxTUN owns a nonpersistent hsulab0. No routing rules, default
// routes or persistent network manager configuration are added. Pass nil
// peers when using OpenPool, which calls AddPeer after each handshake.
func CreateLinuxTUN(ctx context.Context, local protocol.Binding, peers []protocol.Binding) (tun.Device, error) {
	if !local.Valid(time.Now()) {
		return nil, errors.New("invalid Linux mesh binding")
	}
	run, err := linuxIPCommand()
	if err != nil {
		return nil, err
	}
	setup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err = linuxRouteAvailable(setup, run, local.Address()); err != nil {
		return nil, err
	}
	nic, err := newLinuxTUN()
	if err != nil {
		return nil, fmt.Errorf("open exclusive %s: %w", linuxTunnelName, err)
	}
	dev := &linuxTUN{Device: nic, local: local, run: run, peers: make(platformRoutes)}
	if err = dev.setup(setup, peers); err != nil {
		return nil, errors.Join(err, dev.Close())
	}
	return dev, nil
}

// IFF_TUN_EXCL prevents adopting a disconnected persistent interface, even
// if another process creates it between inspecting routes and opening TUN.
func newLinuxTUN() (tun.Device, error) {
	req, err := unix.NewIfreq(linuxTunnelName)
	if err != nil {
		return nil, err
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR | unix.IFF_TUN_EXCL)
	const path = "/dev/net/tun"
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		return nil, errors.Join(err, unix.Close(fd))
	}
	if err = unix.SetNonblock(fd, true); err != nil {
		return nil, errors.Join(err, unix.Close(fd))
	}
	file := os.NewFile(uintptr(fd), path)
	nic, err := tun.CreateTUNFromFile(file, 1280)
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return nic, nil
}

func linuxIPCommand() (linuxRunner, error) {
	for _, path := range []string{"/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"} {
		if _, err := exec.LookPath(path); err != nil {
			continue
		}
		return func(ctx context.Context, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // fixed system paths and validated host addresses
			cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
			out, err := cmd.Output()
			if err != nil {
				return nil, fmt.Errorf("iproute2 %s: %w", args, err)
			}
			return out, nil
		}, nil
	}
	return nil, errors.New("mesh on Linux requires iproute2")
}
