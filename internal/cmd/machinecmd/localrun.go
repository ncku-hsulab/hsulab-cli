package machinecmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// sudoCommand builds the sudo invocation. It is a variable so tests can check the arguments and run
// a stand-in instead of sudo.
var sudoCommand = func(ctx context.Context, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, "sudo", args...) //nolint:gosec // args are fixed templates plus this executable
}

// rootCommand runs this executable directly when the CLI already runs as root, where sudo may not even exist (a
// container). It is a variable so tests can run a stand-in.
var rootCommand = exec.CommandContext

// localRunner runs the same steps as the SSH runner, on this computer, through sudo. Its privileged
// steps are this executable again ("sudo -- hsulab daemon …"), so the person's Portal sign-in and device
// key stay with the user process, and only the daemon commands run as root. It satisfies sshRunner, so
// the SSH enrollment code path is reused as it is.
type localRunner struct {
	exe       string
	portal    string // the Portal origin this computer's daemon trusts; empty is production
	streams   *iostreams.IOStreams
	announced bool
	installed bool // set once `daemon install` succeeded in this run
	// noService uses the hsulabd already running in the foreground: the install and its rollback are skipped, so
	// a daemon this run did not install is never removed.
	noService bool
}

// localDaemonArgs maps the fixed remote command templates to this executable's arguments.
func localDaemonArgs(command string) ([]string, error) {
	if isInstallCommand(command) {
		return []string{"daemon", "install", "--yes"}, nil
	}
	switch command {
	case remoteInstall:
		return []string{"daemon", "install", "--yes"}, nil
	case remoteIdentity:
		return []string{"daemon", "identity"}, nil
	case remoteGenesis:
		return []string{"daemon", "genesis", "--file", "-"}, nil
	case remoteUninstall:
		return []string{"daemon", "uninstall", "--yes", "--purge"}, nil
	}
	return nil, errors.New(msg.T("unsupported_local_step"))
}

// sudoPassedEnv is the allowlist of HSULAB_* variables the sudo child receives: the Connect and Portal endpoints,
// the config directory, the credential store, the update-notifier switch and debug output. Any other variable
// (an agent's or a test's) is not forwarded into a root process.
var sudoPassedEnv = map[string]bool{
	"HSULAB_CONNECT":            true,
	"HSULAB_PORTAL":             true,
	"HSULAB_CONFIG_DIR":         true,
	"HSULAB_CREDENTIAL_STORE":   true,
	"HSULAB_NO_UPDATE_NOTIFIER": true,
	"HSULAB_DEBUG":              true,
	// The automation account's sign-in, for the re-run as the sudo user (reexecAsOwner). The key is a path; the
	// daemon steps do not read it.
	"HSULAB_AUTOMATION_KEY":  true,
	"HSULAB_AUTOMATION_USER": true,
}

// hsulabEnv is the environment that decides which Connect, Portal and CA the child uses, and where its config is:
// every HSULAB_* variable, the resolved config directory, and the certificate bundle variables. sudo resets the
// environment (env_reset), so the child receives these as explicit assignments.
func hsulabEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); sudoPassedEnv[name] {
			out = append(out, kv)
		}
	}
	if dir, err := config.Dir(); err == nil {
		out = append(out, "HSULAB_CONFIG_DIR="+dir)
	}
	for _, k := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v := os.Getenv(k); v != "" {
			out = append(out, k+"="+v)
		}
	}
	sort.Strings(out)
	return out
}

// sudoArgs is the argument list for running exe with args under sudo, with env passed as assignments. "--"
// keeps exe from being read as a sudo option.
func sudoArgs(exe string, args, env []string) []string {
	out := append([]string{"--", "env"}, env...)
	out = append(out, exe)
	return append(out, args...)
}

// portalOrigin is the origin the install passes; see installCommandFor.
func (l *localRunner) portalOrigin() string { return l.portal }

// isInstallCommand reports whether command is the install step (the fixed template, with or without --portal).
func isInstallCommand(command string) bool { return strings.HasPrefix(command, remoteInstall) }

func (l *localRunner) Run(ctx context.Context, _ string, command string, stdin []byte, _ bool) ([]byte, error) {
	args, err := localDaemonArgs(command)
	if err != nil {
		return nil, err
	}
	if l.noService && (isInstallCommand(command) || command == remoteUninstall) {
		return nil, nil
	}
	if isInstallCommand(command) && l.portal != "" {
		args = append(args, "--portal", l.portal)
	}
	asRoot := euid() == 0
	if isInstallCommand(command) && !l.announced && !asRoot {
		l.announced = true
		cmdutil.Status(l.streams, "%s", msg.T("install_sudo_needed"))
	}
	var cmd *exec.Cmd
	if asRoot {
		cmd = rootCommand(ctx, l.exe, args...)
	} else {
		cmd = sudoCommand(ctx, sudoArgs(l.exe, args, hsulabEnv())...)
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	} else if !asRoot {
		// sudo asks for the password on the terminal: hand it over, with nothing typed earlier left in it.
		cmd.Stdin = os.Stdin
		cmdutil.FlushTerminalInput(os.Stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	runErr := cmd.Run()
	if ctx.Err() != nil {
		return out.Bytes(), errCanceled
	}
	if runErr != nil {
		return out.Bytes(), &clierr.Error{
			Exit: clierr.ExitForbidden, Code: "sudo_failed",
			Message: msg.T("sudo_failed_detail", strings.TrimSpace(lastLine(errOut.String()))),
			Err:     runErr,
		}
	}
	if isInstallCommand(command) {
		l.installed = true
	}
	return out.Bytes(), nil
}

// checkDaemon makes sure the hand-started hsulabd answers before anything is enrolled (--no-service).
func (l *localRunner) checkDaemon(ctx context.Context) error {
	if _, err := l.Run(ctx, "", remoteIdentity, nil, false); err != nil {
		return &clierr.Error{Exit: clierr.ExitNotFound, Code: "daemon_not_running", Message: msg.T("no_service_daemon_down"), Hint: msg.T("no_service_daemon_hint"), Err: err}
	}
	return nil
}

// lastLine returns the last non-empty line of s, which is the useful part of a failed command's output.
func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}

// errCanceled is returned when the person cancels with Ctrl-C while a privileged step runs.
var errCanceled = &clierr.Error{Exit: clierr.ExitCanceled, Code: "canceled", Message: msg.T("canceled")}
