package machinecmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/build"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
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
	// helper runs the daemon steps as root when the command was started with sudo (see reexecAsOwner).
	helper *rootHelper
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
	if isInstallCommand(command) {
		if l.portal != "" {
			args = append(args, "--portal", l.portal)
		}
		return l.install(ctx, args)
	}
	out, errOut, runErr := l.step(ctx, command, args, stdin)
	return l.result(ctx, out, errOut, runErr)
}

// install installs hsulabd here. An hsulabd of this version that already runs is used as it is (and is never
// removed on rollback); an older one that is not enrolled is replaced, since installing over it fails; an
// enrolled one stops the run (checked earlier too, before any question).
func (l *localRunner) install(ctx context.Context, args []string) ([]byte, error) {
	st, up := localStatus(ctx)
	switch {
	case up && st.MachineID != "":
		return nil, alreadyEnrolled(st.MachineID)
	case up && st.DaemonVersion == build.Version:
		cmdutil.Status(l.streams, "%s", msg.T("using_running_daemon", st.DaemonVersion))
		return nil, nil
	case up:
		cmdutil.Status(l.streams, "%s", msg.T("replacing_daemon", st.DaemonVersion, build.Version))
		if err := l.uninstallOld(ctx); err != nil {
			return nil, err
		}
	}
	out, errOut, err := l.step(ctx, remoteInstall, args, nil)
	if err != nil && strings.Contains(string(errOut), "already exists") {
		// Installed but not running (stopped, or a broken earlier install): replace it.
		cmdutil.Status(l.streams, "%s", msg.T("replacing_stopped_daemon"))
		if err := l.uninstallOld(ctx); err != nil {
			return nil, err
		}
		out, errOut, err = l.step(ctx, remoteInstall, args, nil)
	}
	if _, err := l.result(ctx, out, errOut, err); err != nil {
		return out, err
	}
	l.installed = true
	return out, nil
}

// uninstallOld removes an hsulabd that is not enrolled, keeping nothing of it.
func (l *localRunner) uninstallOld(ctx context.Context) error {
	out, errOut, err := l.step(ctx, remoteUninstall, []string{"daemon", "uninstall", "--yes", "--purge"}, nil)
	_, err = l.result(ctx, out, errOut, err)
	return err
}

// step runs one daemon step as root: through the root helper when the command was started with sudo, otherwise
// directly (already root) or through sudo.
func (l *localRunner) step(ctx context.Context, command string, args []string, stdin []byte) ([]byte, []byte, error) {
	if l.helper == nil {
		return l.runSelf(ctx, command, args, stdin)
	}
	reply, err := l.helper.run(args, stdin)
	if err == nil && reply.Exit != 0 {
		err = fmt.Errorf("exit status %d", reply.Exit)
	}
	return reply.Stdout, reply.Stderr, err
}

// result turns a step's outcome into what Run returns: its output, or an error carrying what the step said.
func (l *localRunner) result(ctx context.Context, out, errOut []byte, runErr error) ([]byte, error) {
	if ctx.Err() != nil {
		return out, errCanceled
	}
	if runErr != nil {
		detail := failureDetail(string(errOut), runErr)
		return out, &clierr.Error{
			Exit: clierr.ExitForbidden, Code: "sudo_failed",
			Message: msg.T("sudo_failed_detail", detail),
			Err:     runErr,
		}
	}
	return out, nil
}

// localStatus reads this computer's hsulabd status; ok is false when none answers. Tests replace it.
var localStatus = func(ctx context.Context) (localapi.Status, bool) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var st localapi.Status
	if err := localapi.NewClient(localapi.Endpoint).Get(ctx, "status", &st); err != nil {
		return localapi.Status{}, false
	}
	return st, true
}

// alreadyEnrolled stops a run on a computer whose hsulabd already belongs to a machine.
func alreadyEnrolled(machineID string) error {
	return &clierr.Error{
		Exit: clierr.ExitConflict, Code: "already_enrolled",
		Message: msg.T("already_enrolled", machineID), Hint: msg.T("hint_already_enrolled"),
	}
}

// runSelf runs a daemon step as root: directly when this process is root, otherwise through sudo, which asks for
// the password on the terminal.
func (l *localRunner) runSelf(ctx context.Context, command string, args []string, stdin []byte) ([]byte, []byte, error) {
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
	err := cmd.Run()
	return out.Bytes(), errOut.Bytes(), err
}

// installedThisRun reports whether this run installed hsulabd, so only then a failed enrollment removes it.
func (l *localRunner) installedThisRun() bool { return l.installed }

// failureDetail is what a failed step said: the last lines of its error output (the daemon's own message, such as
// "… already exists"), or the exit status when it printed nothing.
func failureDetail(stderr string, err error) string {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	var kept []string
	for _, line := range lines {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "error:"))
		if line != "" && !strings.HasPrefix(line, "Password:") {
			kept = append(kept, line)
		}
	}
	if len(kept) > 3 {
		kept = kept[len(kept)-3:]
	}
	if len(kept) == 0 {
		return err.Error()
	}
	return strings.Join(kept, "; ")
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
