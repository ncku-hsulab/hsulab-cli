package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
)

// Backend is the platform's service manager.
type Backend interface {
	// Install writes the service definition and starts the service. It returns the ledger
	// entries it created, even when it fails part way, so the caller can undo them.
	Install(ctx context.Context, s Spec) ([]LedgerEntry, error)
	// Uninstall stops the service and removes its definition.
	Uninstall(ctx context.Context) error
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
	// Reconcile rewrites the service definition when the release renders it differently from what is installed.
	// It reports whether it did. A running service keeps its old definition until the job is reloaded.
	Reconcile(ctx context.Context, s Spec) (bool, error)
}

// Host abstracts the machine: elevation and the command runner.
type Host struct {
	// Elevated reports administrator/root rights.
	Elevated func() bool
	// Run runs a service-manager command.
	Run unixRunner
}

// Manager ties a layout, a backend and the host together.
type Manager struct {
	Layout  Layout
	Host    Host
	Backend Backend
}

// ErrNotElevated is returned by Install and Uninstall without administrator rights.
var ErrNotElevated = errors.New("administrator rights are required")

// NewManager returns the manager for layout's platform.
func NewManager(l Layout, h Host) (*Manager, error) {
	m := &Manager{Layout: l, Host: h}
	switch l.GOOS {
	case "darwin":
		m.Backend = &launchdBackend{layout: l, run: h.Run}
	case "linux":
		m.Backend = &systemdBackend{layout: l, run: h.Run}
	case "windows":
		m.Backend = newSCMBackend(l)
	default:
		return nil, fmt.Errorf("the daemon service is not supported on %s", l.GOOS)
	}
	return m, nil
}

// CheckInstall rejects existing installations before the command changes the owner,
// trusted Portal or ledger. A dangling symlink is an occupied path too.
func (l Layout) CheckInstall() error {
	for _, path := range []string{l.BinaryPath, l.DefinitionPath} {
		if path == "" {
			continue
		}
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("%s already exists; check `hsulab daemon status` or use `hsulab daemon handoff <local-user>` for a local account change", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// Install copies the running binary to the layout's binary path, writes the service
// definition, and starts it. The ledger file records every created entry, so Uninstall (and the
// daemon's Remove command) can undo exactly what was created. Nothing is overwritten.
func (m *Manager) Install(ctx context.Context, src string, description string) ([]LedgerEntry, error) {
	if !m.Host.Elevated() {
		return nil, ErrNotElevated
	}
	if err := m.Layout.CheckInstall(); err != nil {
		return nil, err
	}
	if err := copyBinary(src, m.Layout.BinaryPath); err != nil {
		return nil, fmt.Errorf("copy binary to %s: %w", m.Layout.BinaryPath, err)
	}
	entries := []LedgerEntry{{Kind: KindFile, Path: m.Layout.BinaryPath}}
	spec := Spec{Exe: m.Layout.BinaryPath, Args: []string{"daemon", ServiceArg}, Description: description}
	more, err := m.Backend.Install(ctx, spec)
	entries = append(entries, more...)
	if err != nil {
		return entries, err
	}
	// The command on PATH is the managed binary too: one hsulab per machine. A name that something else already holds
	// is left alone, and the install still succeeds.
	if created, err := EnsureCommandLink(m.Layout); err != nil && !errors.Is(err, ErrForeign) {
		return entries, err
	} else if created {
		entries = append(entries, LedgerEntry{Kind: KindFile, Path: m.Layout.CommandLinkPath})
	}
	return entries, nil
}

// Uninstall stops and removes the service and the binary copy recorded in the ledger. It does
// not touch the state directory; that is the daemon's Remove command.
func (m *Manager) Uninstall(ctx context.Context) error {
	return m.UninstallWithCleanup(ctx, nil)
}

// UninstallWithCleanup runs cleanup after the service is removed. Keep the executable and its
// command link available for a retry if either the service manager or cleanup fails.
func (m *Manager) UninstallWithCleanup(ctx context.Context, cleanup func() error) error {
	if !m.Host.Elevated() {
		return ErrNotElevated
	}
	if err := m.Backend.Uninstall(ctx); err != nil {
		return err
	}
	if cleanup != nil {
		if err := cleanup(); err != nil {
			return err
		}
	}
	if err := removeCommandLink(m.Layout); err != nil {
		return err
	}
	return fsutil.Remove(m.Layout.BinaryPath)
}

func copyBinary(src, dst string) error {
	// The directory must be traversable by every account: sshd runs the principals helper, which execs this
	// binary, as the unprivileged user nobody (PROTOCOL.md 12.1a, Portal-certificate logins).
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil { //nolint:gosec // G301: the principals helper must be traversable by nobody; the directory holds only the binary
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".hsulab-install-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o755); err != nil { //nolint:gosec // an executable must be world-executable
		return err
	}
	return fsutil.Rename(name, dst)
}
