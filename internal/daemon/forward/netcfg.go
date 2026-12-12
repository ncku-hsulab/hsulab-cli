package forward

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

// Net is the operating-system part of the forward manager: loopback aliases and DNS cache flushes.
// The manager calls it and nothing else touches the system; tests substitute a fake.
type Net interface {
	// AliasBoot scopes ownership to a single OS boot. Empty on systems without aliases.
	AliasBoot(context.Context) (string, error)
	// AddAlias reports whether it created the alias. It makes addr usable as a local address. Linux and Windows route all of 127/8 already,
	// so they do nothing; macOS adds an alias on lo0. Adding an existing alias is not an error.
	AddAlias(ctx context.Context, addr netip.Addr) (bool, error)
	// RemoveAlias undoes AddAlias. Removing an absent alias is not an error.
	RemoveAlias(ctx context.Context, addr netip.Addr) error
	// FlushDNS clears the resolver cache so a changed hosts block takes effect at once.
	FlushDNS(ctx context.Context) error
}

// Exec runs a fixed system tool and returns its combined output.
type Exec func(ctx context.Context, name string, args ...string) (string, error)

// SystemNet is the production Net. GOOS selects the platform behavior.
type SystemNet struct {
	GOOS string
	Run  Exec
}

// NewSystemNet returns the production Net for goos, running commands with exec.
func NewSystemNet(goos string) SystemNet {
	return SystemNet{GOOS: goos, Run: runExec}
}

func runExec(ctx context.Context, name string, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // fixed tools; arguments are validated addresses
	return strings.TrimSpace(string(out)), err
}

func (n SystemNet) AliasBoot(ctx context.Context) (string, error) {
	if n.GOOS != "darwin" {
		return "", nil
	}
	id, err := n.Run(ctx, "/usr/sbin/sysctl", "-n", "kern.bootsessionuuid")
	if err != nil || len(id) != 36 {
		return "", errors.New("cannot identify macOS boot session")
	}
	return id, nil
}

// AddAlias implements Net.
func (n SystemNet) AddAlias(ctx context.Context, addr netip.Addr) (bool, error) {
	if n.GOOS != "darwin" {
		return false, nil
	}
	if has, err := n.hasAlias(ctx, addr); err != nil || has {
		return false, err
	}
	out, err := n.Run(ctx, "ifconfig", "lo0", "alias", addr.String()+"/32")
	if err != nil && !strings.Contains(out, "File exists") {
		return false, fmt.Errorf("add loopback alias %s: %w: %s", addr, err, out)
	}
	return err == nil, nil
}

// RemoveAlias implements Net.
func (n SystemNet) RemoveAlias(ctx context.Context, addr netip.Addr) error {
	if n.GOOS != "darwin" {
		return nil
	}
	if has, err := n.hasAlias(ctx, addr); err != nil || !has {
		return err
	}
	out, err := n.Run(ctx, "ifconfig", "lo0", "-alias", addr.String())
	if err != nil {
		return fmt.Errorf("remove loopback alias %s: %w: %s", addr, err, out)
	}
	return nil
}

// hasAlias reports whether lo0 already carries addr.
func (n SystemNet) hasAlias(ctx context.Context, addr netip.Addr) (bool, error) {
	out, err := n.Run(ctx, "ifconfig", "lo0")
	if err != nil {
		return false, fmt.Errorf("read lo0: %w: %s", err, out)
	}
	return strings.Contains(out, "inet "+addr.String()+" "), nil
}

// FlushDNS implements Net. Failures of the optional steps are not fatal: the hosts file is
// correct either way, and the resolver cache expires on its own.
func (n SystemNet) FlushDNS(ctx context.Context) error {
	switch n.GOOS {
	case "darwin":
		if out, err := n.Run(ctx, "dscacheutil", "-flushcache"); err != nil {
			return fmt.Errorf("flush DNS cache: %w: %s", err, out)
		}
		_, _ = n.Run(ctx, "killall", "-HUP", "mDNSResponder")
	case "windows":
		if out, err := n.Run(ctx, "ipconfig", "/flushdns"); err != nil {
			return fmt.Errorf("flush DNS cache: %w: %s", err, out)
		}
	default:
		_, _ = n.Run(ctx, "resolvectl", "flush-caches")
	}
	return nil
}
