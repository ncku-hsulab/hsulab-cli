package service

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
)

// NullDevice is where launchd sends stdout and stderr: the daemon logs to LogPath itself.
const NullDevice = "/dev/null"

// Reconcile brings the installed service definition in line with this release. An installed daemon is updated by
// replacing its binary, which never rewrites the definition, so the daemon runs this at every start. The new
// definition takes effect at the next load; nothing is unloaded here. It does nothing when the service is not
// installed.
func (m *Manager) Reconcile(ctx context.Context, s Spec) (bool, error) {
	return m.Backend.Reconcile(ctx, s)
}

// RemoveLegacyLog deletes the stdout log that earlier releases had launchd append to without a limit. It removes a
// regular file only: a link at that path is never followed or removed.
func RemoveLegacyLog(l Layout) (bool, error) {
	if l.LegacyLogPath == "" {
		return false, nil
	}
	info, err := os.Lstat(l.LegacyLogPath)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, nil
	}
	return true, os.Remove(l.LegacyLogPath)
}

// rewriteIfChanged writes content to path atomically when the file differs or does not exist yet. A missing
// definition means the service is not installed, so nothing is written.
func rewriteIfChanged(path string, content []byte) (bool, error) {
	current, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if string(current) == string(content) {
		return false, nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".hsulab-def-*")
	if err != nil {
		return false, err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Chmod(name, 0o644); err != nil { //nolint:gosec // service definitions are world-readable
		return false, err
	}
	return true, fsutil.Rename(name, path)
}
