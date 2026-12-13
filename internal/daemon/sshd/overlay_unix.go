//go:build connect2 && unix

package sshd

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// ServeOverlay runs one certificate-only OpenSSH session on an already accepted
// TCP socket. The caller must register the two endpoints with the principals
// helper first, avoid concurrent socket I/O and close conn after this returns.
// No listening socket, configuration file or system SSH service is changed.
func ServeOverlay(ctx context.Context, conn *net.TCPConn) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if conn == nil {
		return net.ErrClosed
	}
	if err := checkOverlayFiles(Paths{}); err != nil {
		return err
	}
	rootAllowed := ReadRootLogin(ctx, ExecRunner{}) == controlv1.SshdStatus_ROOT_LOGIN_ALLOWED
	cmd := exec.CommandContext(ctx, "/usr/sbin/sshd", overlayArgs(rootAllowed)...) //nolint:gosec // only fixed sshd options
	return runOverlay(ctx, conn, cmd)
}

// Refuse an incomplete certificate installation before starting a process.
// The principals helper rechecks the live index and tunnel at login time.
func checkOverlayFiles(paths Paths) error {
	for _, path := range []string{paths.CA(), paths.Helper(), paths.Index(), paths.Tunnels()} {
		info, err := os.Lstat(path)
		if err != nil {
			return errors.Join(ErrPortalCertUnsupported, err)
		}
		if !info.Mode().IsRegular() || info.Size() == 0 || info.Mode().Perm()&0o022 != 0 ||
			(path == paths.Helper() && info.Mode().Perm()&0o005 != 0o005) {
			return ErrPortalCertUnsupported
		}
	}
	data, err := os.ReadFile(paths.CA())
	if err != nil {
		return errors.Join(ErrPortalCertUnsupported, err)
	}
	key, _, opts, rest, err := ssh.ParseAuthorizedKey(data)
	if err != nil || key.Type() != ssh.KeyAlgoED25519 || len(opts) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return ErrPortalCertUnsupported
	}
	return nil
}

func overlayArgs(rootAllowed bool) []string {
	// -i uses stdin/stdout and the usual system host keys. Isolate this
	// connection from LAN authentication methods and user authorized_keys.
	args := []string{
		"-i", "-f", os.DevNull,
		"-o", "AuthenticationMethods publickey",
		"-o", "PubkeyAuthentication yes",
		"-o", "PubkeyAcceptedAlgorithms " + ssh.CertAlgoED25519v01 + "," + ssh.CertAlgoECDSA256v01,
		"-o", "AuthorizedKeysFile none",
		"-o", "AuthorizedKeysCommand none",
		"-o", "AuthorizedPrincipalsFile none",
		"-o", "PasswordAuthentication no",
		"-o", "KbdInteractiveAuthentication no",
		"-o", "HostbasedAuthentication no",
		"-o", "PermitEmptyPasswords no",
		// Retain PAM account and session checks without PAM authentication.
		"-o", "UsePAM yes",
		"-o", "Subsystem sftp internal-sftp",
	}
	root := "no"
	if rootAllowed {
		root = "prohibit-password"
	}
	args = append(args, "-o", "PermitRootLogin "+root)
	// Keep the CA, helper path, endpoint tokens and privilege separation
	// identical to the existing certificate mode.
	for line := range strings.SplitSeq(string(DropIn()), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			args = append(args, "-o", line)
		}
	}
	return args
}

func runOverlay(ctx context.Context, conn *net.TCPConn, cmd *exec.Cmd) (err error) {
	socket, err := conn.File()
	if err != nil {
		return err
	}
	defer socket.Close()
	// inetd programs expect a blocking descriptor. dup shares the socket's
	// status flags with conn. Restore nonblocking mode before returning it.
	fd := int(socket.Fd())
	defer func() { err = errors.Join(err, unix.SetNonblock(fd, true)) }()
	cmd.Stdin, cmd.Stdout = socket, socket
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Cancel = func() error {
		// Stop this session and its SSH workers, never the LAN listener.
		err := unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
		if errors.Is(err, unix.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return nil
}
