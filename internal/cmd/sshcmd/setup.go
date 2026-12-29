package sshcmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// Report is the result of setup, status and uninstall.
type Report struct {
	Action      string `json:"action"`
	Config      string `json:"config"`
	ConfigBlock string `json:"configBlock"`
	KnownHosts  int    `json:"knownHosts"`
	// Certificate summarizes the certificates on disk: "none", or how many are valid.
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	// Checks are about this computer (sign-in, tunnels); Machines are the per-machine preflights.
	Checks   []Check         `json:"checks,omitempty"`
	Machines []MachineReport `json:"machines,omitempty"`
}

func printReport(f *cmdutil.Factory, rep Report) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(rep, func(t *output.Table) {
		t.Field(msg.T("f_config"), rep.Config+" ("+msg.T("block_"+rep.ConfigBlock)+")")
		t.Field(msg.T("f_key"), msg.T("key_"+rep.Key))
		for _, c := range rep.Checks {
			if c.State != StateOK && c.Message != "" {
				t.Row(mark(c.State), "", c.Message)
			}
		}
		for _, m := range rep.Machines {
			lines := machineLines(m)
			for i, line := range lines {
				name, state := "", ""
				if i == 0 {
					name, state = m.Machine, mark(lineState(m))
				}
				t.Row(state, name, line)
			}
		}
	})
}

// lineState is the mark of a machine's first line.
func lineState(m MachineReport) string {
	if !m.Ready {
		return StateFail
	}
	for _, c := range m.Checks {
		if c.State == StateWarn {
			return StateWarn
		}
	}
	return StateOK
}

// machineLines are the human lines of one machine: "ready, logs in as X" or the problems, first first.
func machineLines(m MachineReport) []string {
	var lines []string
	if m.Ready {
		parts := []string{msg.T("ready", m.Host)}
		if m.Command != "" && m.Login != "" && !strings.Contains(m.Command, " "+m.Login+"@") {
			parts = []string{m.Command}
		}
		for _, c := range m.Checks {
			if c.Name == "account" && c.Message != "" {
				parts = append(parts, c.Message)
			}
		}
		lines = append(lines, strings.Join(parts, " · "))
	}
	for _, c := range m.Checks {
		if c.Name == "account" && c.State == StateOK {
			continue
		}
		// The same cause can fail two checks (no host keys because sshd is off): say it once.
		if (c.State == StateFail || c.State == StateWarn) && c.Message != "" && !slices.Contains(lines, c.Message) {
			lines = append(lines, c.Message)
		}
	}
	if len(lines) == 0 {
		lines = []string{msg.T("ready", m.Host)}
	}
	return lines
}

// mark is the state symbol of a report line.
func mark(state string) string {
	switch state {
	case StateFail:
		return "✗"
	case StateWarn:
		return "!"
	}
	return "✓"
}

// Setup makes `ssh <machine>.ssh.hsulab.internal` work: it writes the managed block, creates the key,
// signs in when needed, prepares this computer's tunnels and runs the preflight of every machine the
// person can reach with SSH, fixing what it can (host keys, certificates). Running it again changes
// nothing that is already right.
func Setup(ctx context.Context, e Env) (Report, error) {
	return setup(ctx, e, "")
}

// SetupClient installs the local SSH block and key without touching any other machine.
func SetupClient(ctx context.Context, f *cmdutil.Factory) error {
	e, err := productionEnv(f)
	if err != nil {
		return err
	}
	e.Remote = nil
	_, err = Setup(ctx, e)
	return err
}

// SetupMachine is Setup for one machine: it prepares this computer the same way, then checks and fixes only
// machine. No other machine is listed, asked for a certificate or contacted.
func SetupMachine(ctx context.Context, e Env, machine string) (Report, error) {
	return setup(ctx, e, machine)
}

func setup(ctx context.Context, e Env, only string) (Report, error) {
	action, err := installBlock(e)
	if err != nil {
		return Report{}, err
	}
	if err := os.MkdirAll(e.Keys().Dir, 0o700); err != nil {
		return Report{}, err
	}
	if _, err := e.Keys().EnsureKey(); err != nil {
		return Report{}, err
	}
	rep := e.snapshot()
	rep.Action = action
	if e.Remote == nil {
		return rep, nil
	}
	if e.SignIn != nil {
		if err := e.SignIn(ctx); err != nil {
			return Report{}, err
		}
	}
	local := e.local(ctx)
	if !local.DaemonUp && local.MeshIssue == "" {
		rep.Checks = append(rep.Checks, e.directReady(ctx, true))
	}
	rep.Machines, rep.Checks = e.checkMachines(ctx, true, rep.Checks, only)
	snap := e.snapshot()
	rep.KnownHosts, rep.Certificate = snap.KnownHosts, snap.Certificate
	return rep, nil
}

// Status reports the setup and every machine's preflight without changing anything.
func Status(ctx context.Context, e Env) (Report, error) {
	return status(ctx, e, "")
}

// StatusMachine is Status for one machine only.
func StatusMachine(ctx context.Context, e Env, machine string) (Report, error) {
	return status(ctx, e, machine)
}

func status(ctx context.Context, e Env, only string) (Report, error) {
	rep := e.snapshot()
	rep.Action = "status"
	if e.Remote == nil {
		return rep, nil
	}
	if local := e.local(ctx); !local.DaemonUp && local.MeshIssue == "" {
		rep.Checks = append(rep.Checks, e.directReady(ctx, false))
	}
	rep.Machines, rep.Checks = e.checkMachines(ctx, false, rep.Checks, only)
	return rep, nil
}

// Atomic replacements must preserve a user's dotfiles symlink.
func (e Env) writableConfigPath() (string, error) {
	path := e.ConfigPath()
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return path, nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return filepath.EvalSymlinks(path)
	}
	return path, nil
}

// installBlock writes the managed block and reports what it did.
func installBlock(e Env) (string, error) {
	path, err := e.writableConfigPath()
	if err != nil {
		return "", err
	}
	old, mode, err := readConfig(path)
	if err != nil {
		return "", err
	}
	next := InstallBlock(old, e.blockCommand(), e.Keys().Dir)
	if bytes.Equal(old, next) {
		return "unchanged", nil
	}
	action := "installed"
	if HasBlock(old) {
		action = "updated"
	}
	return action, WriteFileAtomic(path, next, mode)
}

// checkMachines runs the preflight of every machine the person can reach with SSH. A failure to list
// them becomes a check on this computer (usually: not signed in). With only set it checks that one machine and
// does not list the others; the preflight explains a machine the person cannot reach.
func (e Env) checkMachines(ctx context.Context, fix bool, checks []Check, only string) ([]MachineReport, []Check) {
	if only != "" {
		host := only + HostSuffix
		login := ""
		if e.LoginFor != nil {
			login = e.LoginFor(host)
		}
		rep, _ := e.preflight(ctx, fix).Run(ctx, host, login)
		return []MachineReport{rep}, checks
	}
	list, err := e.Remote.List(ctx)
	if err != nil {
		return nil, append(checks, resolveFailure("", err))
	}
	pf := e.preflight(ctx, fix)
	var out []MachineReport
	for _, m := range list {
		if !m.CanSSH {
			continue
		}
		host := m.Name + HostSuffix
		login := ""
		if e.LoginFor != nil {
			login = e.LoginFor(host)
		}
		rep, _ := pf.Run(ctx, host, login)
		out = append(out, rep)
	}
	return out, checks
}

// directReady checks, and with fix prepares, the tunnels this computer opens without hsulabd: its device
// key needs a chain that Connect knows.
func (e Env) directReady(ctx context.Context, fix bool) Check {
	c := Check{Name: "tunnels", State: StateOK}
	ok := func() bool {
		if e.Device == nil {
			return false
		}
		dev, err := e.Device()
		if err != nil {
			return false
		}
		_, _, err = e.Remote.Chain(ctx, dev.KeyID())
		return err == nil
	}
	if ok() {
		return c
	}
	if fix && e.EnsureDevice != nil {
		if err := e.EnsureDevice(ctx); err == nil && ok() {
			c.State = StateFixed
			return c
		}
	}
	c.State, c.Code, c.Message = StateFail, "device_not_ready", msg.T("pf_device_not_ready")
	return c
}

// Uninstall removes the managed block and the known_hosts and certificate files this package wrote.
// The user's private key stays, because the user may have registered it elsewhere. A config file
// that setup created empty stays as an empty file.
func Uninstall(e Env) (Report, error) {
	path, err := e.writableConfigPath()
	if err != nil {
		return Report{}, err
	}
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
	for _, p := range []string{e.KnownHosts(), e.Keys().CertPath()} {
		if err := os.Remove(p); err == nil {
			action = "removed"
		}
	}
	if _, err := os.Stat(e.Keys().CertDir()); err == nil {
		if err := os.RemoveAll(e.Keys().CertDir()); err != nil {
			return Report{}, err
		}
		action = "removed"
	}
	rep := e.snapshot()
	rep.Action = action
	return rep, nil
}

// snapshot reads the current state for a report.
func (e Env) snapshot() Report {
	rep := Report{Config: e.ConfigPath(), ConfigBlock: "absent", Certificate: "none", Key: "absent"}
	if data, _, err := readConfig(e.ConfigPath()); err == nil && HasBlock(data) {
		// A block that setup would rewrite (an older command line or key path) does not work as it is.
		rep.ConfigBlock = "outdated"
		if bytes.Equal(InstallBlock(data, e.blockCommand(), e.Keys().Dir), data) {
			rep.ConfigBlock = "present"
		}
	}
	if data, err := os.ReadFile(e.KnownHosts()); err == nil && strings.TrimSpace(string(data)) != "" {
		rep.KnownHosts = len(strings.Split(strings.TrimSpace(string(data)), "\n"))
	}
	valid := 0
	if entries, err := os.ReadDir(e.Keys().CertDir()); err == nil {
		for _, ent := range entries {
			// Files are <host>-<login>-cert.pub (CertPathFor); each must carry exactly its login.
			_, login, ok := strings.Cut(strings.TrimSuffix(ent.Name(), "-cert.pub"), HostSuffix+"-")
			if ok && strings.HasSuffix(ent.Name(), "-cert.pub") && e.Keys().storedCertAt(filepath.Join(e.Keys().CertDir(), ent.Name()), login, e.Now()) != nil {
				valid++
			}
		}
	}
	if valid > 0 {
		rep.Certificate = strconv.Itoa(valid) + " valid"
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
