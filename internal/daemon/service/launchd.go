package service

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
)

// RenderLaunchd returns the LaunchDaemon plist. It runs at boot, is kept alive, and is throttled
// so a crash loop cannot spin the CPU. stdout and stderr go to NullDevice: the daemon writes its own capped log
// (LogPath, internal/rotlog). launchd would otherwise append to a file without limit.
func RenderLaunchd(l Layout, s Spec) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>` + LaunchdLabel + `</string>
  <key>ProgramArguments</key>
  <array>
`)
	for _, arg := range s.ExecArgs() {
		b.WriteString("    <string>" + xmlText(arg) + "</string>\n")
	}
	b.WriteString(`  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>` + NullDevice + `</string>
  <key>StandardErrorPath</key>
  <string>` + NullDevice + `</string>
</dict>
</plist>
`)
	return b.Bytes()
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// RenderSystemd returns the system unit.
func RenderSystemd(s Spec) []byte {
	return []byte(`# Installed by ` + "`hsulab daemon install`" + `; removed by ` + "`hsulab daemon uninstall`" + `.
[Unit]
Description=` + s.Description + `
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=` + quoteWords(s.ExecArgs()) + `
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
`)
}

// unixRunner is the command runner used by launchd and systemd backends.
type unixRunner func(ctx context.Context, name string, args ...string) error

// launchdBackend installs the LaunchDaemon. launchctl bootstrap loads it into the system domain.
type launchdBackend struct {
	layout Layout
	run    unixRunner
}

func (b *launchdBackend) Install(ctx context.Context, s Spec) ([]LedgerEntry, error) {
	path := b.layout.DefinitionPath
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%s already exists; run `hsulab daemon uninstall` first", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, RenderLaunchd(b.layout, s), 0o644); err != nil { //nolint:gosec // system plists are world-readable
		return nil, err
	}
	entries := []LedgerEntry{{Kind: KindFile, Path: path}}
	if err := b.run(ctx, "launchctl", "bootstrap", "system", path); err != nil {
		return entries, err
	}
	return entries, nil
}

// Reconcile rewrites the plist when its content differs from the one this release renders, then reloads the job
// in the background (the running daemon is the one being unloaded, so the reload runs in a detached helper).
func (b *launchdBackend) Reconcile(ctx context.Context, s Spec) (bool, error) {
	changed, err := rewriteIfChanged(b.layout.DefinitionPath, RenderLaunchd(b.layout, s))
	if err != nil || !changed {
		return changed, err
	}
	// Unload and load the job again: launchd keeps the definition it loaded, not the file. bootout stops this
	// process; bootstrap retries because the old job may still be shutting down.
	script := `sleep 2; /bin/launchctl bootout "system/$1" >/dev/null 2>&1; i=0; until /bin/launchctl bootstrap system "$2" >/dev/null 2>&1 || [ $i -ge 30 ]; do i=$((i+1)); sleep 1; done`
	return true, startDetached("/bin/sh", "-c", script, "hsulab-reload", LaunchdLabel, b.layout.DefinitionPath)
}

func (b *launchdBackend) Uninstall(ctx context.Context) error {
	// bootout fails when the job is not loaded; the file removal still has to happen.
	_ = b.run(ctx, "launchctl", "bootout", "system/"+LaunchdLabel)
	if err := os.Remove(b.layout.DefinitionPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (b *launchdBackend) Start(ctx context.Context) error {
	return b.run(ctx, "launchctl", "kickstart", "-k", "system/"+LaunchdLabel)
}

func (b *launchdBackend) Stop(ctx context.Context) error {
	return b.run(ctx, "launchctl", "kill", "TERM", "system/"+LaunchdLabel)
}
