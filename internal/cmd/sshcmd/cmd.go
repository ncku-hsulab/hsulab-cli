// Package sshcmd implements `hsulab ssh`: the ProxyCommand that carries SSH through HsuLab Connect,
// the managed block in ~/.ssh/config, known_hosts from machine-key-signed host keys, and the
// short-lived Portal certificates (design section 4.6).
package sshcmd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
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
	// PortalOrigin is the configured Portal origin (the account confirmation page).
	PortalOrigin string
	// Command is how the managed block names the hsulab executable (BlockCommand). Empty means
	// DefaultCommand.
	Command string
}

// blockCommand is the command the managed block runs.
func (e Env) blockCommand() string {
	if e.Command == "" {
		return DefaultCommand
	}
	return e.Command
}

// Keys returns the managed key directory of the environment.
func (e Env) Keys() Keys { return Keys{Dir: filepath.Join(e.Home, ".config", "hsulab", "ssh")} }

// ConfigPath is ~/.ssh/config.
func (e Env) ConfigPath() string { return filepath.Join(e.Home, ".ssh", "config") }

// NewCmd returns `hsulab ssh`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ssh",
		Short: "SSH to HsuLab machines through HsuLab Connect",
		Long: `Connects ssh and VS Code Remote-SSH to machines as <machine>.ssh.hsulab.internal. The
connection goes through hsulabd when it runs, or directly to the relay with this computer's device
key otherwise. Host keys come from the machine's signed host-keys document, so there is no
trust-on-first-use prompt.

  hsulab ssh setup       write the managed block to ~/.ssh/config (idempotent)
  hsulab ssh status      show what is set up here
  hsulab ssh uninstall   remove the managed block and the files it uses

On Windows, set remote.SSH.useLocalServer to false in VS Code for HsuLab hosts.`,
	}
	cmd.AddCommand(newProxyCmd(f), newSetupCmd(f), newStatusCmd(f), newUninstallCmd(f), newCertCmd(f), newPrincipalsCmd())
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
				return err
			}
			account := ""
			if len(args) == 3 {
				account = args[2]
			}
			return Proxy(cmd.Context(), env.proxyDeps(), args[0], args[1], account)
		},
	}
}

func newSetupCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "setup",
		Short: "Write the managed block to ~/.ssh/config",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			env, err := productionEnv(f)
			if err != nil {
				return err
			}
			rep, err := Setup(env)
			if err != nil {
				return err
			}
			return printReport(f, rep)
		},
	}
}

func newStatusCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show the SSH setup on this computer",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			env, err := productionEnv(f)
			if err != nil {
				return err
			}
			rep, err := Status(env)
			if err != nil {
				return err
			}
			return printReport(f, rep)
		},
	}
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

func newCertCmd(f *cmdutil.Factory) *cobra.Command {
	var ensure bool
	cmd := &cobra.Command{
		Use:    "cert <host>",
		Short:  "Get or renew the SSH certificate for a machine (run by ssh)",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !ensure {
				return &clierr.Error{Exit: clierr.ExitUsage, Code: "usage", Message: msg.T("use_ensure")}
			}
			env, err := productionEnv(f)
			if err != nil {
				// ssh runs this from a Match exec line: a failure must not break the connection.
				debugf("hsulab ssh cert: %v", err)
				return nil
			}
			// ssh runs this on every connection. Transient Connect errors (rate limits, network) must not
			// reach the terminal: they are debug output, and ssh connects without a certificate.
			outcome, err := Ensure(cmd.Context(), env.Remote, env.Keys(), args[0], env.Now())
			if err != nil {
				debugf("hsulab ssh cert: %v", err)
			} else if outcome == OutcomeRateLimited {
				debugf("hsulab ssh cert: Connect rate limited the certificate request; using the normal keys")
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&ensure, "ensure", false, "get or renew the certificate; do nothing when the machine does not offer it")
	return cmd
}

// newPrincipalsCmd is the hidden helper sshd runs as nobody (AuthorizedPrincipalsCommand).
func newPrincipalsCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "principals <user> <keyID>",
		Short:  "Answer sshd's principals query from the verified policy index",
		Hidden: true,
		Args:   cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			sshd.RunPrincipals(sshd.IndexFile, args[0], args[1], time.Now(), os.Stdout, os.Stderr)
			return nil
		},
	}
}

// Report is the result of setup, status and uninstall.
type Report struct {
	Action      string `json:"action"`
	Config      string `json:"config"`
	ConfigBlock string `json:"configBlock"`
	KnownHosts  int    `json:"knownHosts"`
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

func printReport(f *cmdutil.Factory, rep Report) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(rep, func(t *output.Table) {
		t.Field("action", rep.Action)
		t.Field("config", rep.Config)
		t.Field("configBlock", rep.ConfigBlock)
		t.Field("knownHosts", strconv.Itoa(rep.KnownHosts))
		t.Field("certificate", rep.Certificate)
		t.Field("key", rep.Key)
	})
}

// Setup writes the managed block. Running it again changes nothing.
func Setup(e Env) (Report, error) {
	path := e.ConfigPath()
	old, mode, err := readConfig(path)
	if err != nil {
		return Report{}, err
	}
	next := InstallBlock(old, e.blockCommand())
	action := "unchanged"
	if !bytes.Equal(old, next) {
		action = "installed"
		if HasBlock(old) {
			action = "updated"
		}
		if err := WriteFileAtomic(path, next, mode); err != nil {
			return Report{}, err
		}
	}
	if err := os.MkdirAll(e.Keys().Dir, 0o700); err != nil {
		return Report{}, err
	}
	rep := e.snapshot()
	rep.Action = action
	return rep, nil
}

// Status reports the setup without changing anything.
func Status(e Env) (Report, error) {
	rep := e.snapshot()
	rep.Action = "status"
	return rep, nil
}

// Uninstall removes the managed block and the known_hosts and certificate files this package wrote.
// The user's private key stays, because the user may have registered it elsewhere. A config file
// that setup created empty stays as an empty file.
func Uninstall(e Env) (Report, error) {
	path := e.ConfigPath()
	old, mode, err := readConfig(path)
	if err != nil {
		return Report{}, err
	}
	action := "not_installed"
	if next, removed := RemoveBlock(old); removed {
		if err := WriteFileAtomic(path, next, mode); err != nil {
			return Report{}, err
		}
		action = "removed"
	}
	for _, p := range []string{filepath.Join(e.Keys().Dir, "known_hosts"), e.Keys().CertPath()} {
		if err := os.Remove(p); err == nil {
			action = "removed"
		}
	}
	rep := e.snapshot()
	rep.Action = action
	return rep, nil
}

// snapshot reads the current state for a report.
func (e Env) snapshot() Report {
	rep := Report{Config: e.ConfigPath(), ConfigBlock: "absent", Certificate: "none", Key: "absent"}
	if data, _, err := readConfig(e.ConfigPath()); err == nil && HasBlock(data) {
		rep.ConfigBlock = "present"
	}
	if data, err := os.ReadFile(filepath.Join(e.Keys().Dir, "known_hosts")); err == nil {
		rep.KnownHosts = len(strings.Split(strings.TrimSpace(string(data)), "\n"))
		if strings.TrimSpace(string(data)) == "" {
			rep.KnownHosts = 0
		}
	}
	if c := e.Keys().StoredCert(); c != nil {
		rep.Certificate = "valid until " + validBefore(c).UTC().Format(time.RFC3339)
	}
	if _, ok, err := e.Keys().Load(); err == nil && ok {
		rep.Key = "present"
	}
	return rep
}

// readConfig returns ~/.ssh/config and its mode (0600 for a new file).
func readConfig(path string) ([]byte, os.FileMode, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0o600, nil
	}
	if err != nil {
		return nil, 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	return data, info.Mode().Perm(), nil
}

func (e Env) proxyDeps() ProxyDeps {
	return ProxyDeps{
		Endpoint: e.Endpoint, Remote: e.Remote, Device: e.Device, Dialer: e.Dialer,
		Relay: e.Relay, Now: e.Now, Stdin: e.Stdin, Stdout: e.Stdout, Stderr: e.Stderr,
		KnownHosts: filepath.Join(e.Keys().Dir, "known_hosts"), PortalOrigin: e.PortalOrigin,
	}
}

// productionEnv wires the real home directory, socket, Connect and relay.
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
	return Env{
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
	}, nil
}
