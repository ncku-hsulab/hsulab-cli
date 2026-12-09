// Package service installs hsulabd as a system service: a launchd LaunchDaemon on macOS, a
// systemd system unit on Linux and a Windows service. Every path, command and privilege check
// goes through the types here so tests install into a temporary root without touching the real
// service manager.
package service

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Name and labels of the service on each platform.
const (
	LaunchdLabel = "net.hsulab.hsulabd"
	SystemdUnit  = "hsulabd.service"
	WindowsName  = "hsulabd"
	// ServiceArg is the hidden subcommand the service manager runs.
	ServiceArg = "run"
)

// Layout is where everything the daemon owns lives on one machine. Root prefixes every path, so
// a test layout can sit in a temporary directory; the real system uses an empty Root.
type Layout struct {
	GOOS string
	Root string
	// BinaryPath is the daemon's own copy of the hsulab binary. The daemon updates this file.
	BinaryPath string
	// DefinitionPath is the launchd plist or systemd unit; empty on Windows (SCM keeps it).
	DefinitionPath string
	// StateDir holds the machine key, policy, daemon settings and the ledger (0700, root).
	StateDir string
	// Endpoint is the local API socket path or pipe name (not under Root on Windows).
	Endpoint string
	// LogPath is where launchd writes stdout and stderr; systemd and Windows use their own logs.
	LogPath string
}

// LayoutFor returns the system layout for goos under root. An empty root is the real system root:
// "/" on macOS and Linux, and the system drive (C:\ unless SystemDrive says otherwise) on Windows.
// Without this, paths would be relative and land in the working directory or the current drive.
func LayoutFor(goos, root string) Layout {
	if root == "" {
		root = defaultRoot(goos)
	}
	join := func(parts ...string) string { return joinFor(goos, append([]string{root}, parts...)...) }
	switch goos {
	case "darwin":
		return Layout{
			GOOS: goos, Root: root,
			BinaryPath:     join("usr", "local", "libexec", "hsulabd", "hsulab"),
			DefinitionPath: join("Library", "LaunchDaemons", LaunchdLabel+".plist"),
			StateDir:       join("var", "lib", "hsulabd"),
			Endpoint:       join("var", "run", "hsulabd.sock"),
			LogPath:        join("var", "log", "hsulabd.log"),
		}
	case "windows":
		return Layout{
			GOOS: goos, Root: root,
			BinaryPath: join("Program Files", "hsulab", "hsulab.exe"),
			StateDir:   join("ProgramData", "hsulabd"),
			Endpoint:   `\\.\pipe\hsulabd`,
		}
	default:
		return Layout{
			GOOS: goos, Root: root,
			BinaryPath:     join("usr", "local", "libexec", "hsulabd", "hsulab"),
			DefinitionPath: join("etc", "systemd", "system", SystemdUnit),
			StateDir:       join("var", "lib", "hsulabd"),
			Endpoint:       join("var", "run", "hsulabd.sock"),
		}
	}
}

// defaultRoot is the system root for goos when no root is given.
func defaultRoot(goos string) string {
	if goos == "windows" {
		drive := os.Getenv("SystemDrive")
		if drive == "" {
			drive = "C:"
		}
		return drive + `\`
	}
	return "/"
}

// joinFor joins path elements with the separator of goos, not of the host: a layout for another
// platform (rendering a Linux unit file on Windows, or a test) must keep that platform's form.
// Windows paths are returned with backslashes, drive letters included.
func joinFor(goos string, parts ...string) string {
	if goos != "windows" {
		return path.Join(parts...)
	}
	for i, p := range parts {
		parts[i] = strings.ReplaceAll(p, `\`, "/")
	}
	return strings.ReplaceAll(path.Join(parts...), "/", `\`)
}

// KeyPath is the machine key file inside the state directory (Windows: ACL-restricted).
func (l Layout) KeyPath() string { return filepath.Join(l.StateDir, "machine.key") }

// PolicyPath is the persisted machine policy and revocation state.
func (l Layout) PolicyPath() string { return filepath.Join(l.StateDir, "policy.json") }

// SettingsPath is the daemon's own settings (owner account, relay target, auto-update).
func (l Layout) SettingsPath() string { return filepath.Join(l.StateDir, "settings.json") }

// LedgerPath lists everything the daemon created outside its state directory.
func (l Layout) LedgerPath() string { return filepath.Join(l.StateDir, "ledger.json") }

// PortalKeysPath is the persisted trusted Portal stream-key set (PROTOCOL 12.1, key rotation).
func (l Layout) PortalKeysPath() string { return filepath.Join(l.StateDir, "portal-keys.json") }

// DirectoryStatePath is the persisted directory watermark: the highest snapshot generation accepted and its
// issuedAt, so a restart refuses an older snapshot (PROTOCOL.md 12.1c, H1).
func (l Layout) DirectoryStatePath() string { return filepath.Join(l.StateDir, "directory-state.json") }

// MachineReportSeqPath is the highest sequence number of the signed machine reports (root-only). It keeps the
// numbers strictly increasing across restarts.
func (l Layout) MachineReportSeqPath() string {
	return filepath.Join(l.StateDir, "machine-report-seq.json")
}

// Spec describes the service to install.
type Spec struct {
	// Exe is the absolute path of the binary the service runs (BinaryPath).
	Exe string
	// Args follow Exe (normally just "daemon", "run").
	Args []string
	// Description is shown by the service manager.
	Description string
}

// ExecArgs returns the argv used by the service definitions.
func (s Spec) ExecArgs() []string { return append([]string{s.Exe}, s.Args...) }

// quoteWords quotes a single word for systemd ExecStart: a plain word is returned as is.
func quoteWords(words []string) string {
	out := make([]string, len(words))
	for i, w := range words {
		if w != "" && !strings.ContainsAny(w, " \t\"\\$%;") {
			out[i] = w
			continue
		}
		r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$")
		out[i] = `"` + r.Replace(w) + `"`
	}
	return strings.Join(out, " ")
}
