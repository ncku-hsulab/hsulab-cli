package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
)

// systemdBackend installs a system unit and enables it at boot.
type systemdBackend struct {
	layout Layout
	run    unixRunner
}

func (b *systemdBackend) Install(ctx context.Context, s Spec) ([]LedgerEntry, error) {
	path := b.layout.DefinitionPath
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%s already exists; run `hsulab daemon uninstall` first", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, RenderSystemd(s), 0o644); err != nil { //nolint:gosec // unit files are world-readable
		return nil, err
	}
	entries := []LedgerEntry{{Kind: KindFile, Path: path}}
	if err := b.run(ctx, "systemctl", "daemon-reload"); err != nil {
		return entries, err
	}
	return entries, b.run(ctx, "systemctl", "enable", "--now", SystemdUnit)
}

// Reconcile rewrites the unit when this release renders it differently and reloads systemd's view. The running
// service keeps its current settings until its next start.
func (b *systemdBackend) Reconcile(ctx context.Context, s Spec) (bool, error) {
	changed, err := rewriteIfChanged(b.layout.DefinitionPath, RenderSystemd(s))
	if err != nil || !changed {
		return changed, err
	}
	return true, b.run(ctx, "systemctl", "daemon-reload")
}

func (b *systemdBackend) Uninstall(ctx context.Context) error {
	_ = b.run(ctx, "systemctl", "disable", "--now", SystemdUnit)
	if err := os.Remove(b.layout.DefinitionPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return b.run(ctx, "systemctl", "daemon-reload")
}

func (b *systemdBackend) Start(ctx context.Context) error {
	return b.run(ctx, "systemctl", "restart", SystemdUnit)
}

func (b *systemdBackend) Stop(ctx context.Context) error {
	return b.run(ctx, "systemctl", "stop", SystemdUnit)
}
