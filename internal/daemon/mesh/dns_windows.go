//go:build connect2 && windows

package mesh

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// A second local program must not be able to share the resolver port via SO_REUSEADDR.
func exclusiveDNS(_ string, _ string, c syscall.RawConn) error {
	const exclusiveAddrUse = ^windows.SO_REUSEADDR // SO_EXCLUSIVEADDRUSE in winsock2.h
	var setErr error
	if err := c.Control(func(fd uintptr) {
		setErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, exclusiveAddrUse, 1)
	}); err != nil {
		return err
	}
	return setErr
}

// WindowsDNS publishes only the Connect suffix, and only after both exclusive sockets are live.
func WindowsDNS(ctx context.Context, iface string, lookup func(string) netip.Addr) error {
	if iface != windowsTunnelName {
		return errors.New("invalid Windows DNS interface")
	}
	return serveDNSAt(ctx, net.ListenConfig{Control: exclusiveDNS}, netip.MustParseAddrPort("127.77.0.53:53"), lookup, func(ctx context.Context, _ uint16) (err error) {
		// Even an interrupted Add can leave a local rule. Keep the sockets until cleanup finishes.
		defer func() {
			if cleanup := CleanupWindowsDNS(context.WithoutCancel(ctx)); cleanup != nil {
				slog.Warn("Could not remove the Connect DNS rule", "error", cleanup)
				err = errors.Join(err, cleanup)
			}
		}()
		if err := runNRPT(context.WithoutCancel(ctx), "$install = $true"); err != nil {
			return err
		}
		<-ctx.Done()
		return nil
	})
}

// CleanupWindowsDNS also reclaims a rule left by an interrupted service.
func CleanupWindowsDNS(ctx context.Context) error {
	return runNRPT(ctx, "$install = $false")
}

//go:embed dns_windows.ps1
var nrptScript string

func runNRPT(ctx context.Context, action string) error {
	return runDNSCommand(ctx, action+"\n"+nrptScript)
}

func runDNSCommand(ctx context.Context, script string) error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ps := filepath.Join(system, "WindowsPowerShell", "v1.0")
	// Only static, embedded commands. Do not load profiles or modules from a caller's directory.
	cmd := exec.CommandContext(ctx, filepath.Join(ps, "powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script) //nolint:gosec // G204: System32 binary and embedded script, no machine or user input.
	cmd.Dir = system
	cmd.Env = append(os.Environ(), "PSModulePath="+filepath.Join(ps, "Modules"))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Run(); err != nil {
		if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 23 {
			return errors.New("an existing DNS policy covers hsulab.internal")
		}
		return fmt.Errorf("DNS policy for hsulab.internal unavailable on Windows: %w", err)
	}
	return nil
}
