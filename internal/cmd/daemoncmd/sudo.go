package daemoncmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/elevate"
)

// sudoReexec runs this command again under sudo on Unix, with the terminal attached: this binary's absolute
// path (sudo's secure_path rarely has ~/.local/bin) and the HSULAB_* settings sudo would drop. It returns an
// error when the re-run fails. Windows never re-execs: it reports the missing rights.
var sudoReexec = func(out io.Writer, args []string) error {
	if runtime.GOOS == "windows" {
		return errors.New("windows cannot re-run a command elevated in the same window")
	}
	exe, err := elevate.Executable()
	if err != nil {
		return err
	}
	fmt.Fprintln(out, msg.T("asking_sudo"))
	cmd := exec.Command("sudo", elevate.SudoArgs(exe, args, elevate.Env())...) //nolint:gosec // re-runs this executable with the same arguments
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmdutil.FlushTerminalInput(os.Stdin) // keystrokes typed before sudo asks must not become the password
	return cmd.Run()
}

// Elevated reports whether this process has administrator rights (root on Unix, an elevated token on
// Windows). `hsulab connect machine add` checks it up front on Windows, where it cannot re-run itself elevated.
func Elevated() bool { return isElevated() }

// elevationError says that command needs administrator rights and how to run it with them. Windows
// cannot raise the rights of a running console process; a UAC prompt would start a separate
// window whose output and sign-in context the user does not see, so the CLI says what to run.
func elevationError(goos, command string) error {
	hint := msg.T("hint_admin_unix", sudoCommandLine(command))
	if goos == "windows" {
		hint = msg.T("hint_admin_windows", command)
	}
	return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_elevated", Message: msg.T("needs_admin"), Hint: hint}
}

// sudoCommandLine is command ("hsulab …") with this binary's absolute path, for a hint that says to use sudo:
// `sudo hsulab` is "command not found" when hsulab is in ~/.local/bin, outside sudo's secure_path.
func sudoCommandLine(command string) string {
	rest, ok := strings.CutPrefix(command, "hsulab ")
	if !ok {
		return command
	}
	exe, err := elevate.Executable()
	if err != nil {
		return command
	}
	return exe + " " + rest
}

// installHint is how to install the daemon on goos. On Unix `hsulab daemon install` asks sudo itself.
func installHint(goos string) string {
	if goos == "windows" {
		return msg.T("hint_admin_windows", "hsulab daemon install")
	}
	return msg.T("hint_install_unix", "hsulab daemon install")
}

// elevatedRunError reports a failed sudo re-run. When the command ran under sudo, it has printed
// its own error already; otherwise sudo was missing or refused, and the user gets what to run.
func elevatedRunError(err error, goos string, args []string) error {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return clierr.ErrSilent
	}
	return elevationError(goos, "hsulab "+strings.Join(args, " "))
}
