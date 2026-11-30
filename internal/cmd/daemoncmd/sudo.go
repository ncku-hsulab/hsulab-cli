package daemoncmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
)

// sudoReexec runs this command again under sudo on Unix, with the terminal attached. It returns
// an error when the re-run fails. Windows never re-execs: it reports the missing rights.
var sudoReexec = func(out io.Writer, args []string) error {
	if runtime.GOOS == "windows" {
		return errors.New("run this command from an elevated PowerShell window (Run as Administrator)")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	fmt.Fprintln(out, "hsulab needs administrator rights to install the system service; asking sudo to run this command again.")
	cmd := exec.Command("sudo", append([]string{"--", exe}, args...)...) //nolint:gosec // re-runs this executable with the same arguments
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// Elevated reports whether this process has administrator rights (root on Unix, an elevated token on
// Windows). `hsulab machine add` checks it up front on Windows, where it cannot re-run itself elevated.
func Elevated() bool { return isElevated() }
