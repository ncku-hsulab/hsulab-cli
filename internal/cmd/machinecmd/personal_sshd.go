//go:build connect2

package machinecmd

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// The Connect grant and the operating system's SSH listener have different audiences.
// Never interpret --yes (enrollment) as consent to start a network service.
func checkPersonalSSH(ctx context.Context, streams *iostreams.IOStreams, login string, check func(context.Context) error, start func(context.Context, *iostreams.IOStreams) error) error {
	if check(ctx) == nil {
		cmdutil.Status(streams, "SSH permissions submitted for %s. Local port 22 is listening. Remote login has not been tested.", login)
		return nil
	}
	cmdutil.Status(streams, "SSH permissions submitted for %s. No listener on 127.0.0.1:22. No new signature is needed.", login)
	if !streams.CanPrompt() {
		return nil
	}
	question := "Start OpenSSH now? Other networks may also reach it. / 啟動本機 SSH？區網或外部網路也可能連得到。"
	if runtime.GOOS == "darwin" {
		question = "Turn on Remote Login until disabled? Other networks may also reach it. / 開啟「遠端登入」直到手動關閉？區網或外部網路也可能連得到。"
	}
	yes, err := cmdutil.Ask(ctx, streams, question, false)
	if err != nil || !yes {
		return err
	}
	if err = start(ctx, streams); err != nil {
		cmdutil.Status(streams, "SSH could not start. Check OpenSSH or Remote Login. Connect enrollment is complete. %v", err)
		return nil
	}
	for i := 0; i < 6; i++ {
		if check(ctx) == nil {
			cmdutil.Status(streams, "Local port 22 is listening. Remote login has not been tested.")
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	cmdutil.Status(streams, "Port 22 is still unavailable. Check OpenSSH or Remote Login. Connect enrollment is complete.")
	return nil
}

func startPersonalSSH(ctx context.Context, streams *iostreams.IOStreams) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(ctx, "/usr/bin/sudo", "/usr/sbin/systemsetup", "-setremotelogin", "on")
	case "linux":
		for _, unit := range []string{"ssh.service", "sshd.service"} {
			state, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", "--property=LoadState", "--value", unit).Output() //nolint:gosec // fixed OpenSSH units
			if err == nil && strings.TrimSpace(string(state)) == "loaded" {
				cmd = exec.CommandContext(ctx, "/usr/bin/sudo", "/usr/bin/systemctl", "start", unit) //nolint:gosec // fixed OpenSSH units
				break
			}
		}
	}
	if cmd == nil {
		return exec.ErrNotFound
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = streams.In, streams.ErrOut, streams.ErrOut
	return cmd.Run()
}
