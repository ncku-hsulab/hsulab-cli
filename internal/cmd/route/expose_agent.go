package route

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	svcdef "github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/logging"
)

// agentUnit is the background agent installed for one kept `hsulab service` route.
type agentUnit struct {
	// Manager is launchd, systemd or schtasks.
	Manager string `json:"manager"`
	// Name is the launchd label, systemd unit or scheduled task name.
	Name string `json:"name"`
	// Path is the file that defines it (plist, unit, task XML).
	Path string `json:"path"`
	// Log is the agent's capped log file (rotlog); empty for systemd, whose output goes to journald.
	Log string `json:"log,omitempty"`
}

// agentHost installs agents for the current user without administrator rights. Every path and
// the command runner are fields, so tests install into a temporary home without loading
// anything into launchd, systemd or the Task Scheduler.
type agentHost struct {
	goos         string
	home         string
	configHome   string // $XDG_CONFIG_HOME or ~/.config (systemd user units)
	localAppData string // Windows
	uid          string // launchd domain gui/<uid>
	user         string // Windows DOMAIN\user for the logon trigger
	exe          string
	env          map[string]string
	run          func(ctx context.Context, name string, args ...string) error
}

// agentEnvKeys are passed to the agent so it finds the same settings and sign-in as this shell. HSULAB_LOG_LEVEL is
// the agent's log level (warn when unset): set it in the shell that runs `hsulab service` to create an agent at another
// level.
var agentEnvKeys = []string{"HSULAB_CONFIG_DIR", "HSULAB_CREDENTIAL_STORE", "HSULAB_PORTAL", "XDG_CONFIG_HOME", logging.EnvLevel}

// currentAgentHost describes this computer; replaced in tests.
var currentAgentHost = func() (*agentHost, error) {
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
	h := &agentHost{
		goos: runtime.GOOS, home: home, exe: exe, uid: strconv.Itoa(os.Getuid()),
		configHome:   os.Getenv("XDG_CONFIG_HOME"),
		localAppData: os.Getenv("LOCALAPPDATA"),
		user:         strings.Trim(os.Getenv("USERDOMAIN")+`\`+os.Getenv("USERNAME"), `\`),
		env:          map[string]string{},
		run:          runCommand,
	}
	if h.configHome == "" {
		h.configHome = filepath.Join(home, ".config")
	}
	for _, key := range agentEnvKeys {
		if value := os.Getenv(key); value != "" {
			h.env[key] = value
		}
	}
	if !slices.Contains([]string{"darwin", "linux", "windows"}, h.goos) {
		return nil, errors.New(msg.T("agent_unsupported", h.goos))
	}
	return h, nil
}

func runCommand(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // fixed system tools (launchctl, systemctl, schtasks) with arguments the CLI built
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

var unsafeName = regexp.MustCompile(`[^a-z0-9-]+`)

// agentLabel is the per-route part of every name: the route's hostname label.
func agentLabel(hostname string) string {
	label, _, _ := strings.Cut(strings.ToLower(hostname), ".")
	label = strings.Trim(unsafeName.ReplaceAllString(label, "-"), "-")
	if label == "" {
		label = "route"
	}
	return label
}

// unitFor names the agent for a route on this host.
func (h *agentHost) unitFor(hostname string) *agentUnit {
	label := agentLabel(hostname)
	switch h.goos {
	case "darwin":
		name := "net.hsulab.expose." + label
		return &agentUnit{
			Manager: "launchd", Name: name,
			Path: filepath.Join(h.home, "Library", "LaunchAgents", name+".plist"),
			Log:  filepath.Join(h.home, "Library", "Logs", "hsulab", "expose-"+label+".log"),
		}
	case "windows":
		base := h.localAppData
		if base == "" {
			base = filepath.Join(h.home, "AppData", "Local")
		}
		return &agentUnit{
			// In the root folder: a standard user may create tasks there, but creating a
			// folder such as \hsulab needs administrator rights.
			Manager: "schtasks", Name: `hsulab-expose-` + label,
			Path: filepath.Join(base, "hsulab", "agents", "expose-"+label+".xml"),
			Log:  filepath.Join(base, "hsulab", "logs", "expose-"+label+".log"),
		}
	}
	// systemd keeps the agent's output in journald, which bounds it; no log file is written.
	name := "hsulab-expose-" + label + ".service"
	return &agentUnit{Manager: "systemd", Name: name, Path: filepath.Join(h.configHome, "systemd", "user", name)}
}

// agentArgs is the agent's command line (after the executable).
func (h *agentHost) agentArgs(t exposeTarget, unit *agentUnit) []string {
	args := []string{"service", "agent", "--route", t.routeID, "--hostname", t.hostname, "--host", t.host.String(), "--port", strconv.Itoa(t.port)}
	if unit.Log != "" {
		args = append(args, "--log-file", unit.Log)
	}
	return args
}

// definition renders the plist, unit file or task XML.
func (h *agentHost) definition(t exposeTarget, unit *agentUnit) ([]byte, error) {
	args := append([]string{h.exe}, h.agentArgs(t, unit)...)
	keys := make([]string, 0, len(h.env))
	for key := range h.env {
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
  <string>` + xmlText(unit.Name) + `</string>
  <key>ProgramArguments</key>
  <array>
`)
		for _, arg := range args {
			b.WriteString("    <string>" + xmlText(arg) + "</string>\n")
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
				b.WriteString("    <key>" + xmlText(key) + "</key>\n    <string>" + xmlText(h.env[key]) + "</string>\n")
			}
			b.WriteString("  </dict>\n")
		}
		b.WriteString("</dict>\n</plist>\n")
		return b.Bytes(), nil
	case "systemd":
		quoted := make([]string, len(args))
		for i, arg := range args {
			quoted[i] = systemdQuote(arg)
		}
		var b strings.Builder
		b.WriteString("# Installed by `hsulab service`; removed by `hsulab service stop` or when the route is deleted.\n")
		b.WriteString("[Unit]\nDescription=hsulab service " + strings.ReplaceAll(t.hostname, "%", "%%") + "\n")
		b.WriteString("After=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\n")
		b.WriteString("ExecStart=" + strings.Join(quoted, " ") + "\n")
		for _, key := range keys {
			b.WriteString("Environment=" + systemdQuote(key+"="+h.env[key]) + "\n")
		}
		b.WriteString("Restart=on-failure\nRestartSec=30\n\n[Install]\nWantedBy=default.target\n")
		return []byte(b.String()), nil
	case "schtasks":
		command := make([]string, 0, len(args)-1)
		for _, arg := range args[1:] {
			command = append(command, windowsArg(arg))
		}
		doc := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>hsulab service ` + xmlText(t.hostname) + ` (installed by hsulab service)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>` + xmlText(h.user) + `</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>` + xmlText(h.user) + `</UserId>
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
      <Command>` + xmlText(args[0]) + `</Command>
      <Arguments>` + xmlText(strings.Join(command, " ")) + `</Arguments>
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

// refreshOwnDefinition rewrites this agent's own definition (its plist, unit or task) when the release renders it
// differently, so an agent created by an earlier release uses the capped log and the null device for launchd output.
// It touches only the file for this route under the current user's home; launchd and systemd use the new file at the
// next load, and nothing is unloaded here. A definition that does not exist (the agent was started by hand) is left
// alone.
func refreshOwnDefinition(t exposeTarget) (bool, error) {
	host, err := currentAgentHost()
	if err != nil {
		return false, err
	}
	unit := host.unitFor(t.hostname)
	current, err := os.ReadFile(unit.Path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	data, err := host.definition(t, unit)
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

// install writes the agent's definition and starts it now and at every sign-in.
func (h *agentHost) install(ctx context.Context, t exposeTarget) (*agentUnit, error) {
	unit := h.unitFor(t.hostname)
	data, err := h.definition(t, unit)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(unit.Path); err == nil {
		return nil, errors.New(msg.T("agent_exists", unit.Path, agentLabel(t.hostname)))
	}
	if err := os.MkdirAll(filepath.Dir(unit.Path), 0o700); err != nil {
		return nil, err
	}
	if unit.Manager != "systemd" {
		if err := os.MkdirAll(filepath.Dir(unit.Log), 0o700); err != nil {
			return nil, err
		}
	}
	if err := os.WriteFile(unit.Path, data, 0o600); err != nil {
		return nil, err
	}
	if err := h.load(ctx, unit); err != nil {
		_ = os.Remove(unit.Path)
		if unit.Manager == "schtasks" && accessDenied(err) {
			return nil, &clierr.Error{
				Exit: clierr.ExitForbidden, Code: "agent_not_permitted",
				Message: msg.T("task_access_denied", unit.Name), Hint: msg.T("hint_task_access_denied", t.port), Err: err,
			}
		}
		return nil, err
	}
	return unit, nil
}

func (h *agentHost) load(ctx context.Context, unit *agentUnit) error {
	switch unit.Manager {
	case "launchd":
		return h.run(ctx, "launchctl", "bootstrap", "gui/"+h.uid, unit.Path)
	case "systemd":
		if err := h.run(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
			return err
		}
		return h.run(ctx, "systemctl", "--user", "enable", "--now", unit.Name)
	case "schtasks":
		if err := h.run(ctx, "schtasks", "/Create", "/TN", unit.Name, "/XML", unit.Path, "/F"); err != nil {
			return err
		}
		return h.run(ctx, "schtasks", "/Run", "/TN", unit.Name)
	}
	return fmt.Errorf("unknown service manager %q", unit.Manager)
}

// uninstall stops the agent and removes its definition. self is true when the agent removes
// itself: it then exits on its own instead of being stopped (launchd's bootout ends it, last).
func (h *agentHost) uninstall(ctx context.Context, unit *agentUnit, self bool) error {
	var problems []error
	switch unit.Manager {
	case "launchd":
		if err := os.Remove(unit.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, err)
		}
		_ = h.run(ctx, "launchctl", "bootout", "gui/"+h.uid+"/"+unit.Name)
	case "systemd":
		args := []string{"--user", "disable", unit.Name}
		if !self {
			args = []string{"--user", "disable", "--now", unit.Name}
		}
		_ = h.run(ctx, "systemctl", args...)
		if err := os.Remove(unit.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, err)
		}
		_ = h.run(ctx, "systemctl", "--user", "daemon-reload")
	case "schtasks":
		if !self {
			_ = h.run(ctx, "schtasks", "/End", "/TN", unit.Name)
		}
		_ = h.run(ctx, "schtasks", "/Delete", "/TN", unit.Name, "/F")
		if err := os.Remove(unit.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, err)
		}
	default:
		return fmt.Errorf("unknown service manager %q", unit.Manager)
	}
	return errors.Join(problems...)
}

// accessDenied recognizes Windows' access-denied text in a tool's output, in the languages the
// lab's computers use (schtasks localizes it and exits 1 for every failure).
func accessDenied(err error) bool {
	text := strings.ToLower(err.Error())
	for _, s := range []string{"access is denied", "存取被拒", "拒絕存取", "拒绝访问"} {
		if strings.Contains(text, s) {
			return true
		}
	}
	return false
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// systemdQuote quotes one ExecStart/Environment word: specifiers and variables are literal.
func systemdQuote(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(s)
	return `"` + s + `"`
}

// windowsArg quotes one argument the way CommandLineToArgvW reads it back.
func windowsArg(s string) string {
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
