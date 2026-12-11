// Package agentunit installs and runs the background agents hsulab keeps for the signed-in person: launchd
// LaunchAgents on macOS, systemd user units on Linux and scheduled tasks on Windows. Every agent runs as the
// person, never as root, and installing one needs no administrator rights.
//
// Agents are named by a kind and a label, so `hsulab service` (kind "expose") and `hsulab connect port` (kind
// "connect") share one naming and install path without colliding.
package agentunit

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	svcdef "github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/logging"
)

// ErrInstalled means an agent with this name already has a definition file.
var ErrInstalled = errors.New("agent already installed")

// ErrUnsupported means this platform has no agent manager.
var ErrUnsupported = errors.New("background agents are not supported on this platform")

// Unit is one installed agent. Its JSON form is stored in the records of `hsulab service`.
type Unit struct {
	// Manager is launchd, systemd or schtasks.
	Manager string `json:"manager"`
	// Name is the launchd label, systemd unit or scheduled task name.
	Name string `json:"name"`
	// Path is the file that defines it (plist, unit, task XML).
	Path string `json:"path"`
	// Log is the agent's capped log file (rotlog); empty for systemd, whose output goes to journald.
	Log string `json:"log,omitempty"`
}

// Spec describes an agent to install.
type Spec struct {
	// Kind and Label name the agent, for example "expose" and a route's label, or "connect" and "ports".
	Kind  string
	Label string
	// Description is the text shown in the unit (systemd Description, task description).
	Description string
	// Args is the command line after the executable. Definition adds --log-file when the platform keeps a log file.
	Args []string
}

// Host installs agents for the current user. Every path and the command runner are fields, so tests install into a
// temporary home without loading anything into launchd, systemd or the Task Scheduler.
type Host struct {
	Goos         string
	Home         string
	ConfigHome   string // $XDG_CONFIG_HOME or ~/.config (systemd user units)
	LocalAppData string // Windows
	UID          string // launchd domain gui/<uid>
	User         string // Windows DOMAIN\user for the logon trigger
	Exe          string
	Env          map[string]string
	Run          func(ctx context.Context, name string, args ...string) error
	// Query runs a read-only command and returns its output. Nil runs the command and returns its combined output.
	Query func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// EnvKeys are passed to every agent so it finds the same settings and sign-in as the shell that created it.
// HSULAB_LOG_LEVEL is the agent's log level (warn when unset).
var EnvKeys = []string{"HSULAB_CONFIG_DIR", "HSULAB_CREDENTIAL_STORE", "HSULAB_PORTAL", "XDG_CONFIG_HOME", logging.EnvLevel}

// Current describes this computer and this user. It returns ErrUnsupported on other platforms.
func Current() (*Host, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if !slices.Contains([]string{"darwin", "linux", "windows"}, runtime.GOOS) {
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, runtime.GOOS)
	}
	h := &Host{
		Goos: runtime.GOOS, Home: home, Exe: exe, UID: strconv.Itoa(os.Getuid()),
		ConfigHome:   os.Getenv("XDG_CONFIG_HOME"),
		LocalAppData: os.Getenv("LOCALAPPDATA"),
		User:         strings.Trim(os.Getenv("USERDOMAIN")+`\`+os.Getenv("USERNAME"), `\`),
		Env:          map[string]string{},
		Run:          runCommand,
	}
	if h.ConfigHome == "" {
		h.ConfigHome = filepath.Join(home, ".config")
	}
	for _, key := range EnvKeys {
		if value := os.Getenv(key); value != "" {
			h.Env[key] = value
		}
	}
	return h, nil
}

// query runs a read-only command and returns its output.
func (h *Host) query(ctx context.Context, name string, args ...string) ([]byte, error) {
	if h.Query != nil {
		return h.Query(ctx, name, args...)
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // fixed system tools with arguments the CLI built
}

// Alive reports whether the agent is running now, as the service manager says. It writes nothing to disk. The Task
// Scheduler is asked through PowerShell's State property, which is the same English word on every language of Windows.
func (h *Host) Alive(ctx context.Context, unit *Unit) bool {
	switch unit.Manager {
	case "launchd":
		out, err := h.query(ctx, "launchctl", "print", "gui/"+h.UID+"/"+unit.Name)
		return err == nil && strings.Contains(string(out), "state = running")
	case "systemd":
		out, err := h.query(ctx, "systemctl", "--user", "is-active", unit.Name)
		return err == nil && strings.TrimSpace(string(out)) == "active"
	case "schtasks":
		script := "(Get-ScheduledTask -TaskName '" + strings.ReplaceAll(unit.Name, "'", "''") + "').State"
		out, err := h.query(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
		return err == nil && strings.TrimSpace(string(out)) == "Running"
	}
	return false
}

func runCommand(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // fixed system tools (launchctl, systemctl, schtasks) with arguments the CLI built
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UnitFor names the agent described by spec on this host. The name depends only on Kind and Label.
func (h *Host) UnitFor(spec Spec) *Unit {
	base := spec.Kind + "-" + spec.Label
	switch h.Goos {
	case "darwin":
		name := "net.hsulab." + spec.Kind + "." + spec.Label
		return &Unit{
			Manager: "launchd", Name: name,
			Path: filepath.Join(h.Home, "Library", "LaunchAgents", name+".plist"),
			Log:  filepath.Join(h.Home, "Library", "Logs", "hsulab", base+".log"),
		}
	case "windows":
		dataDir := h.LocalAppData
		if dataDir == "" {
			dataDir = filepath.Join(h.Home, "AppData", "Local")
		}
		return &Unit{
			// In the root folder: a standard user may create tasks there, but creating a folder such as \hsulab
			// needs administrator rights.
			Manager: "schtasks", Name: `hsulab-` + base,
			Path: filepath.Join(dataDir, "hsulab", "agents", base+".xml"),
			Log:  filepath.Join(dataDir, "hsulab", "logs", base+".log"),
		}
	}
	// systemd keeps the agent's output in journald, which bounds it; no log file is written.
	name := "hsulab-" + base + ".service"
	return &Unit{Manager: "systemd", Name: name, Path: filepath.Join(h.ConfigHome, "systemd", "user", name)}
}

// commandLine is the agent's command line: the executable, the spec's arguments, and the capped log file when the
// platform has one.
func (h *Host) commandLine(spec Spec, unit *Unit) []string {
	args := append([]string{h.Exe}, spec.Args...)
	if unit.Log != "" {
		args = append(args, "--log-file", unit.Log)
	}
	return args
}

// Definition renders the plist, unit file or task XML for spec.
func (h *Host) Definition(spec Spec, unit *Unit) ([]byte, error) {
	args := h.commandLine(spec, unit)
	keys := make([]string, 0, len(h.Env))
	for key := range h.Env {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	switch unit.Manager {
	case "launchd":
		var b bytes.Buffer
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>` + XMLText(unit.Name) + `</string>
  <key>ProgramArguments</key>
  <array>
`)
		for _, arg := range args {
			b.WriteString("    <string>" + XMLText(arg) + "</string>\n")
		}
		b.WriteString(`  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ThrottleInterval</key>
  <integer>30</integer>
  <key>ProcessType</key>
  <string>Background</string>
  <key>StandardOutPath</key>
  <string>` + svcdef.NullDevice + `</string>
  <key>StandardErrorPath</key>
  <string>` + svcdef.NullDevice + `</string>
`)
		if len(keys) > 0 {
			b.WriteString("  <key>EnvironmentVariables</key>\n  <dict>\n")
			for _, key := range keys {
				b.WriteString("    <key>" + XMLText(key) + "</key>\n    <string>" + XMLText(h.Env[key]) + "</string>\n")
			}
			b.WriteString("  </dict>\n")
		}
		b.WriteString("</dict>\n</plist>\n")
		return b.Bytes(), nil
	case "systemd":
		quoted := make([]string, len(args))
		for i, arg := range args {
			quoted[i] = SystemdQuote(arg)
		}
		var b strings.Builder
		b.WriteString("# Installed by hsulab as a background agent; removed by hsulab when it is no longer needed.\n")
		b.WriteString("[Unit]\nDescription=" + strings.ReplaceAll(spec.Description, "%", "%%") + "\n")
		b.WriteString("After=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\n")
		b.WriteString("ExecStart=" + strings.Join(quoted, " ") + "\n")
		for _, key := range keys {
			b.WriteString("Environment=" + SystemdQuote(key+"="+h.Env[key]) + "\n")
		}
		b.WriteString("Restart=on-failure\nRestartSec=30\n\n[Install]\nWantedBy=default.target\n")
		return []byte(b.String()), nil
	case "schtasks":
		command := make([]string, 0, len(args)-1)
		for _, arg := range args[1:] {
			command = append(command, WindowsArg(arg))
		}
		doc := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>` + XMLText(spec.Description) + ` (installed by hsulab)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>` + XMLText(h.User) + `</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>` + XMLText(h.User) + `</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Hidden>true</Hidden>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + XMLText(args[0]) + `</Command>
      <Arguments>` + XMLText(strings.Join(command, " ")) + `</Arguments>
    </Exec>
  </Actions>
</Task>
`
		// schtasks reads task XML as UTF-16 with a byte-order mark.
		units := utf16.Encode([]rune(strings.ReplaceAll(doc, "\n", "\r\n")))
		out := make([]byte, 0, 2+2*len(units))
		out = append(out, 0xFF, 0xFE)
		for _, u := range units {
			out = append(out, byte(u&0xFF), byte(u>>8))
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown service manager %q", unit.Manager)
}

// Refresh rewrites the agent's definition when this release renders it differently, so an agent created by an
// earlier release uses the capped log and the null device for launchd output. It touches only the file of this
// agent; the new file takes effect at the agent's next load. A definition that does not exist is left alone (the
// agent was started by hand) and reports false.
func (h *Host) Refresh(spec Spec) (bool, error) {
	unit := h.UnitFor(spec)
	current, err := os.ReadFile(unit.Path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	data, err := h.Definition(spec, unit)
	if err != nil {
		return false, err
	}
	if bytes.Equal(current, data) {
		return false, nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(unit.Path), ".hsulab-agent-*")
	if err != nil {
		return false, err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return false, err
	}
	return true, fsutil.Rename(name, unit.Path)
}

// Install writes the agent's definition and starts it now and at every sign-in. An existing definition is an error
// wrapping ErrInstalled, and nothing is changed.
func (h *Host) Install(ctx context.Context, spec Spec) (*Unit, error) {
	unit := h.UnitFor(spec)
	data, err := h.Definition(spec, unit)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(unit.Path); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrInstalled, unit.Path)
	}
	if err := os.MkdirAll(filepath.Dir(unit.Path), 0o700); err != nil {
		return nil, err
	}
	if unit.Log != "" {
		if err := os.MkdirAll(filepath.Dir(unit.Log), 0o700); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(unit.Path, data, 0o600); err != nil {
		return nil, err
	}
	if err := h.load(ctx, unit); err != nil {
		_ = os.Remove(unit.Path)
		return nil, err
	}
	return unit, nil
}

// Ensure makes the agent described by spec run now and at every sign-in. It installs the agent when it is missing;
// otherwise it refreshes the definition and starts the agent when it is not running. It is safe to call repeatedly.
func (h *Host) Ensure(ctx context.Context, spec Spec) (*Unit, error) {
	unit := h.UnitFor(spec)
	if _, err := os.Stat(unit.Path); errors.Is(err, os.ErrNotExist) {
		return h.Install(ctx, spec)
	}
	if _, err := h.Refresh(spec); err != nil {
		return nil, err
	}
	if h.running(ctx, unit) {
		return unit, nil
	}
	if err := h.load(ctx, unit); err != nil {
		return nil, err
	}
	return unit, nil
}

// running reports whether the agent is loaded and running. Task Scheduler has no cheap answer, so a task is always
// started again; its IgnoreNew policy keeps a second instance from starting.
func (h *Host) running(ctx context.Context, unit *Unit) bool {
	switch unit.Manager {
	case "launchd":
		return h.Run(ctx, "launchctl", "print", "gui/"+h.UID+"/"+unit.Name) == nil
	case "systemd":
		return h.Run(ctx, "systemctl", "--user", "is-active", "--quiet", unit.Name) == nil
	}
	return false
}

func (h *Host) load(ctx context.Context, unit *Unit) error {
	switch unit.Manager {
	case "launchd":
		return h.Run(ctx, "launchctl", "bootstrap", "gui/"+h.UID, unit.Path)
	case "systemd":
		if err := h.Run(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
			return err
		}
		return h.Run(ctx, "systemctl", "--user", "enable", "--now", unit.Name)
	case "schtasks":
		if err := h.Run(ctx, "schtasks", "/Create", "/TN", unit.Name, "/XML", unit.Path, "/F"); err != nil {
			return err
		}
		return h.Run(ctx, "schtasks", "/Run", "/TN", unit.Name)
	}
	return fmt.Errorf("unknown service manager %q", unit.Manager)
}

// Uninstall stops the agent and removes its definition. self is true when the agent removes itself: it then exits on
// its own instead of being stopped (launchd's bootout ends it, last).
func (h *Host) Uninstall(ctx context.Context, unit *Unit, self bool) error {
	var problems []error
	switch unit.Manager {
	case "launchd":
		if err := os.Remove(unit.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, err)
		}
		_ = h.Run(ctx, "launchctl", "bootout", "gui/"+h.UID+"/"+unit.Name)
	case "systemd":
		args := []string{"--user", "disable", unit.Name}
		if !self {
			args = []string{"--user", "disable", "--now", unit.Name}
		}
		_ = h.Run(ctx, "systemctl", args...)
		if err := os.Remove(unit.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, err)
		}
		_ = h.Run(ctx, "systemctl", "--user", "daemon-reload")
	case "schtasks":
		if !self {
			_ = h.Run(ctx, "schtasks", "/End", "/TN", unit.Name)
		}
		_ = h.Run(ctx, "schtasks", "/Delete", "/TN", unit.Name, "/F")
		if err := os.Remove(unit.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, err)
		}
	default:
		return fmt.Errorf("unknown service manager %q", unit.Manager)
	}
	return errors.Join(problems...)
}

// AccessDenied recognizes Windows' access-denied text in a tool's output, in the languages the lab's computers use
// (schtasks localizes it and exits 1 for every failure).
func AccessDenied(err error) bool {
	text := strings.ToLower(err.Error())
	for _, s := range []string{"access is denied", "存取被拒", "拒絕存取", "拒绝访问"} {
		if strings.Contains(text, s) {
			return true
		}
	}
	return false
}

// XMLText escapes s for an XML element or attribute.
func XMLText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// SystemdQuote quotes one ExecStart/Environment word: specifiers and variables are literal.
func SystemdQuote(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(s)
	return `"` + s + `"`
}

// WindowsArg quotes one argument the way CommandLineToArgvW reads it back.
func WindowsArg(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for _, r := range s {
		switch r {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes*2+1))
			b.WriteRune(r)
			slashes = 0
			continue
		default:
			b.WriteString(strings.Repeat(`\`, slashes))
			slashes = 0
			b.WriteRune(r)
			continue
		}
	}
	b.WriteString(strings.Repeat(`\`, slashes*2))
	b.WriteByte('"')
	return b.String()
}
