package sshcmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// localSSHDAddr is this computer's sshd. hsulabd splices tunnels to the same address.
const localSSHDAddr = "127.0.0.1:22"

// dialLocalSSHD connects to this computer's sshd.
func dialLocalSSHD(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return d.DialContext(ctx, "tcp", localSSHDAddr)
}

// CheckLocalSSHD checks the loopback listener used by hsulabd, without attempting a login.
func CheckLocalSSHD(ctx context.Context) error {
	c, err := dialLocalSSHD(ctx)
	if err == nil {
		_ = c.Close()
	}
	return err
}

// productionLocal reads this computer's state: the machine its hsulabd runs as (GET /v1/status), its
// sshd, and its accounts.
func productionLocal(ctx context.Context, endpoint string) Local {
	l := Local{
		GOOS: runtime.GOOS,
		SSHD: CheckLocalSSHD,
		AccountExists: func(name string) bool {
			_, err := user.Lookup(name)
			return err == nil
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var st localapi.Status
	if err := localapi.NewClient(endpoint).Get(ctx, "status", &st); err == nil {
		l.DaemonUp, l.MachineID = true, st.MachineID
		if requiresMesh && (!st.Connected || st.MachineID == "") {
			l.MeshIssue = "daemon_offline"
		}
	} else if requiresMesh {
		l.MeshIssue = "local_daemon_unreachable"
	}
	return l
}

// sshLogin is the account ssh asks for on host with the person's config, read from `ssh -G`. The Match
// exec line answers at once during the probe (probeEnv). Without ssh it is the local user name.
func sshLogin(configPath, host string) string {
	if path, err := exec.LookPath("ssh"); err == nil {
		args := []string{"-G", host}
		if _, err := os.Stat(configPath); err == nil {
			args = []string{"-G", "-F", configPath, host}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // ssh from PATH with fixed options and a HsuLab host name
		cmd.Env = append(os.Environ(), probeEnv+"=1")
		if out, err := cmd.Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if v, ok := strings.CutPrefix(line, "user "); ok {
					return strings.TrimSpace(v)
				}
			}
		}
	}
	if u, err := user.Current(); err == nil {
		name := u.Username
		if i := strings.LastIndexByte(name, '\\'); i >= 0 { // DOMAIN\name on Windows
			name = name[i+1:]
		}
		return name
	}
	return ""
}

// deviceLabel names this computer in the person's device list.
func deviceLabel() string {
	host, _ := os.Hostname()
	return host
}

// explain prints a proxy failure for the person reading ssh's output (a terminal, or VS Code's log): one
// line, "hsulab: <what is wrong and what to do>", with the stable code as a dim suffix. ssh prints
// "Connection closed" after the proxy exits, so this is the last line of ours above it. The cause behind
// the message is shown with HSULAB_DEBUG. The exit code stays the clierr one.
func explain(stderr io.Writer, err error) error {
	if err == nil || errors.Is(err, clierr.ErrSilent) {
		return err
	}
	e := clierr.AsError(err)
	if stderr != nil {
		_, _ = fmt.Fprintln(stderr, "hsulab: "+output.Sanitize(e.Error(), true)+codeSuffix(stderr, e.Code))
		if e.Err != nil {
			debugf("hsulab connect ssh: %v", e.Err)
		}
	}
	return clierr.Silent(e.Exit)
}

// warn prints a check that does not stop the login, in the same form as explain.
func warn(stderr io.Writer, c Check) {
	if stderr == nil || c.Message == "" {
		return
	}
	_, _ = fmt.Fprintln(stderr, "hsulab: "+output.Sanitize(c.Message, true)+codeSuffix(stderr, c.Code))
}

// codeSuffix is " (code)", dim on a terminal; empty for codes that only restate the message.
func codeSuffix(w io.Writer, code string) string {
	if code == "" || code == "error" {
		return ""
	}
	if f, ok := w.(*os.File); ok && term.IsTerminal(int(f.Fd())) && os.Getenv("NO_COLOR") == "" {
		return " \x1b[2m(" + code + ")\x1b[0m"
	}
	return " (" + code + ")"
}
