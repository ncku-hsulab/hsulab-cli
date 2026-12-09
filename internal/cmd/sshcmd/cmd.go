// Package sshcmd implements `hsulab ssh`: the ProxyCommand that carries SSH through HsuLab Connect,
// the managed block in ~/.ssh/config, known_hosts from machine-key-signed host keys, and the
// short-lived Portal certificates (design section 4.6).
package sshcmd

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/authcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/devicecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
)

// Env is everything the commands use. Tests build one with fakes; production uses productionEnv.
type Env struct {
	Home     string
	Endpoint string
	Remote   Remote
	Device   func() (Device, error)
	Dialer   transport.Dialer
	Relay    transport.Target
	Now      func() time.Time
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	// PortalOrigin is the configured Portal origin (machine pages, the account confirmation page).
	PortalOrigin string
	// Command is how the managed block names the hsulab executable (BlockCommand). Empty means
	// DefaultCommand.
	Command string
	// Local describes this computer: its hsulabd, sshd and accounts.
	Local func(ctx context.Context) Local
	// SignIn signs the person in through the existing browser flow when there is no usable sign-in.
	// Only setup calls it.
	SignIn func(ctx context.Context) error
	// EnsureDevice gives this computer's device key its chain, so tunnels can open without hsulabd.
	// Only setup calls it, and only when no hsulabd runs here.
	EnsureDevice func(ctx context.Context) error
	// LoginFor is the account ssh asks for on host (ssh -G), "" when it cannot tell.
	LoginFor func(host string) string
	// DialLocalSSHD connects to this computer's sshd, for a login to the machine itself.
	DialLocalSSHD func(ctx context.Context) (net.Conn, error)

	// doctor is the network the doctor probes; the zero value is the real one.
	doctor doctorNet
}

// blockCommand is the command the managed block runs.
func (e Env) blockCommand() string {
	if e.Command == "" {
		return DefaultCommand
	}
	return e.Command
}

// Keys returns the managed key directory of the environment.
func (e Env) Keys() Keys {
	k := Keys{Dir: filepath.Join(e.Home, ".config", "hsulab", "ssh")}
	if e.Device != nil {
		if dev, err := e.Device(); err == nil {
			k.Device = dev.KeyID()
		}
	}
	return k
}

// ConfigPath is ~/.ssh/config.
func (e Env) ConfigPath() string { return filepath.Join(e.Home, ".ssh", "config") }

// KnownHosts is the managed known_hosts file.
func (e Env) KnownHosts() string { return filepath.Join(e.Keys().Dir, "known_hosts") }

// local returns what is known about this computer; nothing when Local is unset.
func (e Env) local(ctx context.Context) Local {
	if e.Local == nil {
		return Local{}
	}
	return e.Local(ctx)
}

// preflight returns the preflight for this environment.
func (e Env) preflight(ctx context.Context, fix bool) Preflight {
	return Preflight{
		Remote: e.Remote, Keys: e.Keys(), KnownHosts: e.KnownHosts(), PortalOrigin: e.PortalOrigin,
		Local: e.local(ctx), Now: e.Now, Fix: fix,
	}
}

// NewCmd returns `hsulab ssh`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ssh",
		Short: "SSH to HsuLab machines through HsuLab Connect",
		Long: `Connects ssh and VS Code Remote-SSH to machines as <machine>.ssh.hsulab.internal. The
connection goes to the relay with this computer's device key, and the HsuLab certificate is bound
to that key; a computer without a device key goes through its hsulabd, and a login to the computer
you are on goes to its own sshd. Host keys come from the machine's signed host-keys document, so
there is no trust-on-first-use prompt. Logins use a 1-hour HsuLab certificate that ssh gets and
renews by itself.

  hsulab ssh setup [machine]    set up this computer and check every machine you can reach (or only one)
  hsulab ssh status [machine]   show what is set up here and what each machine (or one) still needs
  hsulab ssh uninstall   remove the managed block and the files it uses

On Windows, set remote.SSH.useLocalServer to false in VS Code for HsuLab hosts.`,
	}
	cmd.AddCommand(newProxyCmd(f), newSetupCmd(f), newStatusCmd(f), newUninstallCmd(f), newCertCmd(f), newPrincipalsCmd())
	return cmd
}

// NewConnectCmd returns `hsulab connect ssh`: `hsulab ssh status` and `hsulab ssh setup` under the unified
// `hsulab connect` entry, built by the same constructors. The managed SSH config keeps naming `hsulab ssh proxy`.
func NewConnectCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ssh",
		Short: "SSH setup and checks, as hsulab ssh",
		Long: `The same as ` + "`hsulab ssh status`" + ` and ` + "`hsulab ssh setup`" + `. With a machine, only that machine is checked:

  hsulab connect ssh status [machine]   what still stops a login (changes nothing)
  hsulab connect ssh setup [machine]    set up this computer and fix what it can

The rest of the SSH commands (uninstall, and the proxy ssh runs) stay under ` + "`hsulab ssh`" + `.`,
	}
	cmd.AddCommand(newStatusCmd(f), newSetupCmd(f))
	return cmd
}

func newProxyCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "proxy <host> <port> [account]",
		Short: "Connect stdin and stdout to a machine's sshd (ProxyCommand)",
		Args:  cobra.RangeArgs(2, 3),
		RunE: func(cmd *cobra.Command, args []string) error {
			env, err := productionEnv(f)
			if err != nil {
				return explain(os.Stderr, err)
			}
			account := ""
			if len(args) == 3 {
				account = args[2]
			}
			return explain(env.Stderr, Proxy(cmd.Context(), env.proxyDeps(), args[0], args[1], account))
		},
	}
}

func newSetupCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "setup [machine]",
		Short: "Set up SSH on this computer and check every machine you can reach",
		Long: `Writes the managed block to ~/.ssh/config (idempotent; the rest of the file keeps its meaning),
creates this computer's SSH key, signs you in when needed, and checks every machine you can reach:
online, SSH on, your access, its signed host keys, your 1-hour certificate and the account you log
in as. It fixes what it can and says what to do for the rest.

With a machine, only that machine is checked and fixed: no other machine is listed, asked for a
certificate or contacted.`,
		Example: `  hsulab ssh setup
  hsulab ssh setup gpu1`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			machine, err := machineArg(args)
			if err != nil {
				return err
			}
			env, err := productionEnv(f)
			if err != nil {
				return err
			}
			rep, err := setup(cmd.Context(), env, machine)
			if err != nil {
				return err
			}
			return printReport(f, rep)
		},
	}
}

func newStatusCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "status [machine]",
		Short: "Show the SSH setup on this computer and what each machine still needs",
		Long: `Reports the managed block, the key and certificates on this computer and, for every machine you can
reach with SSH, what still stops a login. It changes nothing. With a machine, only that machine is
checked.`,
		Example: `  hsulab ssh status
  hsulab ssh status gpu1`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			machine, err := machineArg(args)
			if err != nil {
				return err
			}
			env, err := productionEnv(f)
			if err != nil {
				return err
			}
			rep, err := status(cmd.Context(), env, machine)
			if err != nil {
				return err
			}
			return printReport(f, rep)
		},
	}
}

// machineArg reads the optional machine argument: a machine name, or its host <machine>.ssh.hsulab.internal.
func machineArg(args []string) (string, error) {
	if len(args) == 0 {
		return "", nil
	}
	name := args[0]
	if m, ok := MachineName(name); ok {
		name = m
	}
	if !names.ValidLabel(name) {
		return "", clierr.UsageError("%s", msg.T("bad_machine_arg", args[0]))
	}
	return name, nil
}

func newUninstallCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall",
		Short: "Remove the managed block and the files it uses",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			env, err := productionEnv(f)
			if err != nil {
				return err
			}
			rep, err := Uninstall(env)
			if err != nil {
				return err
			}
			return printReport(f, rep)
		},
	}
}

// probeEnv is set for the `ssh -G` that LoginFor runs: the Match exec line then answers at once
// without asking Connect for anything.
const probeEnv = "HSULAB_SSH_PROBE"

func newCertCmd(f *cmdutil.Factory) *cobra.Command {
	var ensure bool
	cmd := &cobra.Command{
		Use:   "cert <host>",
		Short: "Get or renew the SSH certificate for a machine (run by ssh)",
		Long: `ssh runs this from the managed block's Match exec line on every connection. It exits 0 when a
valid certificate for the host is on disk, so ssh uses it, and 1 otherwise, so ssh uses the
person's own keys. It prints nothing: the proxy explains a missing certificate.`,
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !ensure {
				return &clierr.Error{Exit: clierr.ExitUsage, Code: "usage", Message: msg.T("use_ensure")}
			}
			if os.Getenv(probeEnv) != "" {
				return clierr.Silent(clierr.ExitError)
			}
			env, err := productionEnv(f)
			if err != nil {
				debugf("hsulab ssh cert: %v", err)
				return clierr.Silent(clierr.ExitError)
			}
			res, err := Ensure(cmd.Context(), env.Remote, env.Keys(), args[0], env.Now())
			if err != nil {
				debugf("hsulab ssh cert: %v", err)
			} else if !res.Usable() {
				debugf("hsulab ssh cert: no certificate (%s %s)", res.Outcome, res.Code)
			}
			if err != nil || !res.Usable() {
				return clierr.Silent(clierr.ExitError)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&ensure, "ensure", false, "get or renew the certificate; exit 1 when there is none")
	return cmd
}

// newPrincipalsCmd is the hidden helper sshd runs as nobody (AuthorizedPrincipalsCommand).
func newPrincipalsCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "principals <user> <keyID> [endpoint...]",
		Short:  "Answer sshd's principals query from the verified policy index and the live tunnels",
		Hidden: true,
		Args:   cobra.MinimumNArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			sshd.RunPrincipals(sshd.IndexFile, sshd.TunnelsFile, args[0], args[1], args[2:], time.Now(), os.Stdout, os.Stderr)
			return nil
		},
	}
}

func (e Env) proxyDeps() ProxyDeps {
	return ProxyDeps{
		Endpoint: e.Endpoint, Remote: e.Remote, Device: e.Device, Dialer: e.Dialer,
		Relay: e.Relay, Now: e.Now, Stdin: e.Stdin, Stdout: e.Stdout, Stderr: e.Stderr,
		KnownHosts: e.KnownHosts(), PortalOrigin: e.PortalOrigin, Keys: e.Keys(),
		Local: e.Local, DialLocalSSHD: e.DialLocalSSHD,
	}
}

// productionEnv wires the real home directory, socket, Connect, relay and sign-in.
func productionEnv(f *cmdutil.Factory) (Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Env{}, err
	}
	r := core.DefaultRelay
	cfg, err := f.Config()
	if err != nil {
		return Env{}, err
	}
	exe, _ := os.Executable()
	e := Env{
		Command:      BlockCommand(exe),
		PortalOrigin: cfg.PortalURL(),
		Home:         home,
		Endpoint:     localapi.Endpoint,
		Remote:       connectRemote{f: f},
		Device:       productionDevice(f),
		Dialer:       &transport.Client{},
		Relay:        transport.Target{Host: r.Host, QUICAddr: r.QUICAddr, TCPAddr: r.TCPAddr, WSURL: r.WSURL},
		Now:          time.Now,
		Stdin:        os.Stdin,
		Stdout:       os.Stdout,
		Stderr:       os.Stderr,
		SignIn:       func(ctx context.Context) error { return authcmd.EnsureSignedIn(ctx, f) },
		EnsureDevice: func(ctx context.Context) error {
			return devicecmd.EnsureChain(ctx, f, authcmd.DeviceSession(f), deviceLabel(), false)
		},
		DialLocalSSHD: dialLocalSSHD,
	}
	e.Local = func(ctx context.Context) Local { return productionLocal(ctx, e.Endpoint) }
	e.LoginFor = func(host string) string { return sshLogin(e.ConfigPath(), host) }
	return e, nil
}
