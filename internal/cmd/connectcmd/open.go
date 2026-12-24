package connectcmd

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/smbcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/sshcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/connectview"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// opened is the result of `connect open`.
type opened struct {
	connectview.Service
	// Opened is false when the address is the answer, or when nothing could be started here.
	Opened bool `json:"opened"`
	// Path is the folder of an SMB service on this computer.
	Path string `json:"path,omitempty"`
}

// openFolder and runSSH are replaced in tests.
var (
	openFolder = smbcmd.Open
	runSSH     = startSSH
)

func newOpenCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "open <machine> [service]",
		Short: "Open a service of a machine",
		Long: `Opens a service the way its type is used: a web page in the browser, SSH in this terminal, shared folders in
the file manager, Remote Desktop and VNC in their own programs. For the rest it prints the address.

Name the service by name, type or port. Without one it opens the only service, or asks which.`,
		Example: `  hsulab connect open gpu1
  hsulab connect open gpu1 jupyter
  hsulab connect open nas smb
  hsulab connect open gpu1 8080`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			want := ""
			if len(args) == 2 {
				want = args[1]
			}
			return openService(cmd.Context(), f, machineRef(args[0]), want)
		},
	}
}

func machineRef(s string) string {
	return strings.TrimSuffix(strings.ToLower(s), "."+connectview.Suffix)
}

func openService(ctx context.Context, f *cmdutil.Factory, machine, want string) error {
	view, err := connectview.Read(ctx, f, machine)
	if err != nil {
		return err
	}
	m, err := view.Find(machine)
	if err != nil {
		return err
	}
	service, err := chooseService(ctx, f, m, want)
	if err != nil {
		return err
	}
	result := opened{Service: service}
	kind, _ := connectview.TypeByKey(service.Type)
	network := computerNetwork()
	switch how := kind.How; {
	case service.Via == "terminal":
		if err := f.Browser(service.Open); err != nil {
			return openError(service.Open, err)
		}
		result.Opened = true
	case how == connectview.OpenFolder:
		if result.Path, err = folderPath(ctx, f, m); err != nil {
			return err
		}
		if err := f.Browser(result.Path); err != nil {
			return openError(result.Path, err)
		}
		result.Opened = true
	case how == connectview.OpenSSH:
		if !network.Computer(ctx).Joined {
			return connectview.NotJoined()
		}
		if f.IOStreams.CanPrompt() && f.IOStreams.IsStdoutTTY() && f.Output.Format == "" && f.Output.JQ == "" {
			return runSSH(ctx, f, m, service)
		}
	case how == connectview.OpenBrowser || how == connectview.OpenApp:
		to, err := network.Verify(ctx, view, m.ID, service.Port)
		if err != nil {
			return err
		}
		host := to.Host
		service.Host, service.Address = host, host+":"+strconv.Itoa(service.Port)
		service.Open = connectview.Link(kind, runtime.GOOS, m.Name, host, "", service.Port)
		result.Service = service
		if err := startLink(ctx, f, service.Open); err != nil {
			return openError(service.Open, err)
		}
		result.Opened = true
	default:
		if network.Computer(ctx).Joined && m.Address != "" {
			host := network.HostOf(ctx, m)
			service.Host, service.Address = host, host+":"+strconv.Itoa(service.Port)
			service.Open = connectview.Link(kind, runtime.GOOS, m.Name, host, "", service.Port)
			result.Service = service
		} else {
			return connectview.NotJoined()
		}
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(result, func(t *output.Table) {
		switch {
		case result.Path != "":
			t.Row(result.Path)
		case service.Open != "":
			t.Row(service.Open)
		default:
			t.Row(service.Address)
		}
	})
}

func openError(what string, err error) error {
	return &clierr.Error{Exit: clierr.ExitError, Code: "open_failed", Message: msg.T("open_failed", what), Hint: msg.T("hint_open_failed", what), Err: err}
}

// chooseService finds the service want names (its name, type or port), or the only one there is.
func chooseService(ctx context.Context, f *cmdutil.Factory, m connectview.Machine, want string) (connectview.Service, error) {
	named := slices.DeleteFunc(m.Services(), func(s connectview.Service) bool { return s.Ports != "" })
	matches := named
	if want != "" {
		matches = slices.DeleteFunc(slices.Clone(named), func(s connectview.Service) bool { return s.Name != want })
		if len(matches) == 0 {
			matches = slices.DeleteFunc(slices.Clone(named), func(s connectview.Service) bool {
				return s.Type != want && (s.Port == 0 || strconv.Itoa(s.Port) != want)
			})
		}
		if len(matches) == 0 {
			// Not listed, but a share of a range or of every port may still open it.
			port, _ := strconv.Atoi(want)
			if t, ok := connectview.TypeByKey(want); ok {
				port = t.Port
			}
			if port > 0 && port != 22 && m.Allows("TCP", port) {
				return m.Service("", "TCP", port), nil
			}
		}
	}
	var choices []string
	for _, s := range matches {
		choices = append(choices, s.Name)
	}
	switch {
	case len(matches) == 1:
		return matches[0], nil
	case len(matches) == 0:
		e := &clierr.Error{Exit: clierr.ExitNotFound, Code: "service_not_found", Message: msg.T("no_service_here", m.Name), Hint: msg.T("hint_request")}
		if want != "" {
			e.Message = msg.T("service_not_found", m.Name, want)
		}
		if len(named) > 0 {
			for _, s := range named {
				choices = append(choices, s.Name)
			}
			e.Hint = msg.T("hint_name_service", m.Name, strings.Join(choices, ", "))
			e.Details = map[string]any{"services": named}
		} else if len(m.Services()) > 0 {
			e.Hint = msg.T("hint_name_port", m.Name)
		}
		return connectview.Service{}, e
	case !f.IOStreams.CanPrompt():
		return connectview.Service{}, &clierr.Error{
			Exit: clierr.ExitUsage, Code: "service_ambiguous", Message: msg.T("service_ambiguous", m.Name),
			Hint: msg.T("hint_name_service", m.Name, strings.Join(choices, ", ")), Details: map[string]any{"services": matches},
		}
	}
	options := make([]string, len(matches))
	for i, s := range matches {
		options[i] = output.Sanitize(typeLabel(s.Type)+" · "+s.Name+"  "+s.Address, false)
	}
	i, err := cmdutil.Select(ctx, f.IOStreams, msg.T("which_service"), options, 0)
	if err != nil {
		return connectview.Service{}, err
	}
	return matches[i], nil
}

// folderPath connects the machine's folders when needed and picks the one to show.
func folderPath(ctx context.Context, f *cmdutil.Factory, m connectview.Machine) (string, error) {
	paths, err := openFolder(ctx, f, m.ID)
	if err != nil {
		return "", err
	}
	if len(paths) == 0 {
		return "", &clierr.Error{Exit: clierr.ExitNotFound, Code: "service_not_found", Message: msg.T("service_not_found", m.Name, "smb")}
	}
	i := 0
	if len(paths) > 1 {
		if i, err = cmdutil.Select(ctx, f.IOStreams, msg.T("which_folder"), paths, 0); err != nil {
			return "", err
		}
	}
	return paths[i], nil
}

// startLink opens a URL with the program registered for it. Windows has no URL for Remote Desktop, only a command.
func startLink(ctx context.Context, f *cmdutil.Factory, link string) error {
	if name, arg, ok := strings.Cut(link, " "); ok && name == "mstsc" {
		cmd := exec.CommandContext(context.WithoutCancel(ctx), "mstsc.exe", arg) //nolint:gosec // the address was built here; the program outlives this command
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	}
	return f.Browser(link)
}

// startSSH sets up SSH for the machine the first time, then hands this terminal to ssh.
func startSSH(ctx context.Context, f *cmdutil.Factory, m connectview.Machine, service connectview.Service) error {
	path, err := exec.LookPath("ssh")
	if err != nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "ssh_missing", Message: msg.T("ssh_missing"), Err: err}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if config, err := os.ReadFile(filepath.Join(home, ".ssh", "config")); err != nil || !sshcmd.HasBlock(config) {
		setup := sshcmd.NewConnectCmd(f)
		setup.SetArgs([]string{"setup", m.Name})
		setup.SilenceErrors, setup.SilenceUsage = true, true
		if err := setup.ExecuteContext(ctx); err != nil {
			return err
		}
	}
	// ssh uses the name even without system DNS: the managed block connects it through hsulabd.
	args := strings.Fields(service.Open)[1:]
	cmd := exec.CommandContext(ctx, path, append([]string{"--"}, args...)...) //nolint:gosec // ssh from PATH; the host is a checked Connect name
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return clierr.Silent(clierr.ExitCode(exit.ExitCode()))
	}
	return err
}
