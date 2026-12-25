package machinecmd

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/daemoncmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/elevate"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// runCodeEnrollment is `machine add --code`: method A. It needs no sign-in on this computer. Connect shows a
// user code and the machine's words, and a signed-in device approves them in the browser. The daemon is
// installed first if it is not running. Root is needed for that, so the command runs again under sudo.
func runCodeEnrollment(ctx context.Context, f *cmdutil.Factory, req addRequest) error {
	streams := f.IOStreams
	if runtime.GOOS == "windows" {
		if !daemoncmd.Elevated() {
			return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_elevated", Message: msg.T("windows_needs_admin"), Hint: msg.T("windows_admin_hint", "hsulab connect machine add --code")}
		}
	} else if os.Geteuid() != 0 {
		return rerunCodeAsRoot(ctx, streams, req)
	}
	exe, err := elevate.Executable()
	if err != nil {
		return err
	}
	def := ""
	if req.name == "" {
		def = defaultLocalName()
	}
	portal, err := portalOriginFor(f)
	if err != nil {
		return err
	}
	installedByRun := false
	res, err := enrollWithNames(ctx, namePlan{
		chooser:  newNameChooser(streams, req.yes, nil),
		def:      def,
		explicit: req.name,
		attempt: func(ctx context.Context, name string) (enrollResult, error) {
			// installed is kept across attempts: a daemon this run installed is removed if the run finally fails.
			if !daemonRunning(ctx) {
				cmdutil.Status(streams, "%s", msg.T("installing_daemon"))
				installArgs := []string{"daemon", "install", "--yes"}
				if portal != "" {
					installArgs = append(installArgs, "--portal", portal)
				}
				if err := runDaemon(ctx, exe, installArgs...); err != nil {
					return enrollResult{}, err
				}
				installedByRun = true
				// The service starts asynchronously: its socket can appear just after install returns.
				if !waitDaemonReady(ctx, daemonRunning, codeDaemonTries, codeDaemonStep) {
					return enrollResult{installed: installedByRun}, &clierr.Error{Exit: clierr.ExitError, Code: "daemon_not_ready", Message: msg.T("daemon_not_ready"), Hint: msg.T("daemon_not_ready_hint")}
				}
			}
			res, err := enrollLocal(ctx, f, name, req.kind, req.joinSecret, req.yes)
			res.installed = installedByRun
			return res, err
		},
		rollback: func(ctx context.Context) error {
			return runDaemon(ctx, exe, "daemon", "uninstall", "--yes", "--purge")
		},
		keepInstalledOnNameConflict: true,
	})
	if err != nil {
		return err
	}
	cmdutil.Status(streams, "%s", msg.T("added", res.Name))
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	cmdutil.Status(streams, "%s", msg.T("next_machine_list"))
	return printer.Print(res, func(t *output.Table) {
		t.Field("Machine", res.Name+" ("+res.MachineID+")")
		if res.MachineWords != "" {
			t.Field("Machine words", res.MachineWords)
		}
	})
}

// rerunCodeAsRoot runs `machine add --code` through sudo, so the daemon steps have root. It runs as root, not
// as the original user, because the daemon is root-owned.
func rerunCodeAsRoot(ctx context.Context, streams *iostreams.IOStreams, req addRequest) error {
	exe, err := elevate.Executable()
	if err != nil {
		return err
	}
	args := []string{"connect", "machine", "add", "--code"}
	if req.name != "" {
		args = append(args, "--name", req.name)
	}
	if req.kind != "" && req.kind != "PERSONAL" {
		args = append(args, "--kind", req.kind)
	}
	if req.joinSecret != "" {
		args = append(args, "--join-secret", req.joinSecret)
	}
	if req.yes {
		args = append(args, "--yes")
	}
	cmdutil.Status(streams, "%s", msg.T("sudo_needed"))
	cmd := sudoCommand(ctx, elevate.SudoArgs(exe, args, elevate.Env())...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmdutil.FlushTerminalInput(os.Stdin) // keystrokes typed before sudo asks must not become the password
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return errCanceled // The run under sudo said what it left behind.
		}
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "sudo_failed", Message: msg.T("sudo_failed"), Err: err}
	}
	return nil
}

// daemonRunning reports whether hsulabd answers on its local API.
func daemonRunning(ctx context.Context) bool {
	var id localapi.Identity
	return localapi.NewClient(localapi.Endpoint).Get(ctx, "identity", &id) == nil
}

// runDaemon runs this executable's daemon command as root. Its output is kept and shown only on failure.
func runDaemon(ctx context.Context, exe string, args ...string) error {
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(ctx, exe, args...) //nolint:gosec // this executable with fixed daemon arguments
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return errCanceled
		}
		return &clierr.Error{Exit: clierr.ExitError, Code: "daemon_failed", Message: msg.T("daemon_step_failed", strings.TrimSpace(lastLine(errOut.String()))), Err: err}
	}
	return nil
}

// codeDaemonTries and codeDaemonStep bound the wait for a freshly installed hsulabd (tests shorten them).
var (
	codeDaemonTries = 30
	codeDaemonStep  = time.Second
)

// waitDaemonReady polls ready until it reports true, tries times, with step between polls. It stops at ctx.
func waitDaemonReady(ctx context.Context, ready func(context.Context) bool, tries int, step time.Duration) bool {
	for i := 0; i < tries; i++ {
		if ready(ctx) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(step):
		}
	}
	return false
}
