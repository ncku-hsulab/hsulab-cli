package machinecmd

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// sudoCommand builds the sudo invocation. It is a variable so tests can check the arguments and run
// a stand-in instead of sudo.
var sudoCommand = func(ctx context.Context, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, "sudo", args...) //nolint:gosec // args are fixed templates plus this executable
}

// localRunner runs the same steps as the SSH runner, on this computer, through sudo. Its privileged
// steps are this executable again ("sudo -- hsulab daemon …"), so the person's Portal sign-in and device
// key stay with the user process, and only the daemon commands run as root. It satisfies sshRunner, so
// the SSH enrollment code path is reused as it is.
type localRunner struct {
	exe       string
	streams   *iostreams.IOStreams
	announced bool
	installed bool // set once `daemon install` succeeded in this run
}

// localDaemonArgs maps the fixed remote command templates to this executable's arguments.
func localDaemonArgs(command string) ([]string, error) {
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
	return nil, errors.New("本機不支援的步驟")
}

// sudoArgs is the argument list for running exe with args under sudo. "--" keeps exe from being read as
// a sudo option.
func sudoArgs(exe string, args []string) []string {
	return append([]string{"--", exe}, args...)
}

func (l *localRunner) Run(ctx context.Context, _ string, command string, stdin []byte, _ bool) ([]byte, error) {
	args, err := localDaemonArgs(command)
	if err != nil {
		return nil, err
	}
	if command == remoteInstall && !l.announced {
		l.announced = true
		cmdutil.Status(l.streams, "安裝 hsulabd 需要系統管理員權限，系統會要求輸入 sudo 密碼。")
	}
	cmd := sudoCommand(ctx, sudoArgs(l.exe, args)...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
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
			Message: "系統管理員步驟沒有完成: " + strings.TrimSpace(lastLine(errOut.String())),
			Err:     runErr,
		}
	}
	if command == remoteInstall {
		l.installed = true
	}
	return out.Bytes(), nil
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
var errCanceled = &clierr.Error{Exit: clierr.ExitCanceled, Code: "canceled", Message: "已取消"}
