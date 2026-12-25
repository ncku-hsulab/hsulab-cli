// Package smbcmd implements `hsulab connect smb`: folders of any Connect machine that shares SMB, connected to this
// computer with the system's own SMB client and password store.
package smbcmd

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/authcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/machinecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/connectview"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// NewCmd returns `hsulab connect smb`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "smb",
		Short: "Connect shared folders (SMB) of a machine to this computer",
		Long: `Connects the shared folders of any machine that shares SMB (TCP 445) with you.

  hsulab connect smb setup nas            sign in, choose folders and connect them
  hsulab connect smb status               what is connected, and what stops the rest
  hsulab connect smb uninstall nas        disconnect and forget the password

The password is kept where the system keeps such passwords: Keychain on macOS, the desktop's password
store or a root-only file on Linux, Credential Manager on Windows.`,
	}
	cmd.AddCommand(newSetupCmd(f), newStatusCmd(f), newUninstallCmd(f), newMountCmd(f), newSystemCmd(f))
	return cmd
}

// newDeps wires the real system; tests replace it.
var newDeps = func(f *cmdutil.Factory) (*deps, error) {
	m, err := systemMounter(f.IOStreams)
	if err != nil {
		return nil, err
	}
	path, err := statePath()
	if err != nil {
		return nil, err
	}
	return &deps{
		f: f, network: connectview.SystemNetwork(), shares: listShares, accounts: portalAccounts(f), mount: m, statePath: path,
		view: func(ctx context.Context, only string) (connectview.View, error) {
			return connectview.Read(ctx, f, only)
		},
		signIn: func(ctx context.Context) error {
			if !f.IOStreams.CanPrompt() {
				return nil
			}
			return authcmd.EnsureSignedIn(ctx, f)
		},
		secret:   func(ctx context.Context, prompt string) (string, error) { return askSecret(ctx, f, prompt) },
		readable: readFolder,
		join: func(ctx context.Context) error {
			// The joined computer is progress, not this command's result: it goes to stderr.
			streams := *f.IOStreams
			streams.Out = streams.ErrOut
			child := *f
			child.IOStreams, child.Output = &streams, output.Options{Format: "table"}
			add := machinecmd.NewConnectCmd(&child)
			add.SetArgs([]string{"add"})
			add.SilenceErrors, add.SilenceUsage = true, true
			return add.ExecuteContext(ctx)
		},
	}, nil
}

// askSecret reads a password without showing it.
func askSecret(ctx context.Context, f *cmdutil.Factory, prompt string) (string, error) {
	in, ok := f.IOStreams.In.(*os.File)
	if !ok {
		return "", clierr.UsageError("%s", msg.T("password_required"))
	}
	show, err := hideInput(in)
	if err != nil {
		return "", err
	}
	defer func() {
		show()
		_, _ = io.WriteString(f.IOStreams.ErrOut, "\n")
	}()
	return cmdutil.Answer(ctx, f.IOStreams, func() {
		_, _ = io.WriteString(f.IOStreams.ErrOut, output.Sanitize(prompt, true)+": ")
	})
}

// readFolder reads one entry of a folder, within a limit: a dead network mount can block for minutes.
func readFolder(path string) error {
	if strings.Contains(path, "://") {
		return nil // a desktop without a path for programs: the file manager opens the URL
	}
	done := make(chan error, 1)
	go func() {
		dir, err := os.Open(path)
		if err == nil {
			_, err = dir.Readdirnames(1)
			_ = dir.Close()
			if err == io.EOF { //nolint:errorlint // Readdirnames returns io.EOF itself for an empty folder
				err = nil
			}
		}
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(35 * time.Second):
		return os.ErrDeadlineExceeded
	}
}

func machineRef(s string) string {
	return strings.TrimSuffix(strings.ToLower(s), "."+connectview.Suffix)
}

func newSetupCmd(f *cmdutil.Factory) *cobra.Command {
	var opts setupOptions
	cmd := &cobra.Command{
		Use:   "setup <machine> [folder...]",
		Short: "Sign in to a machine's shared folders and connect them",
		Long: `Checks that this computer can reach the machine, asks for the account and password there, lists the
folders you can open, connects the ones you choose, and connects them again at login. On macOS a folder
that was lost comes back within a minute.

Run it again at any time: it keeps what works, repairs the rest, and adds the folders you name.`,
		Example: `  hsulab connect smb setup nas
  hsulab connect smb setup nas projects
  hsulab connect smb setup nas home --username alice --password-stdin < password.txt`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := newDeps(f)
			if err != nil {
				return err
			}
			report, err := d.setup(cmd.Context(), machineRef(args[0]), args[1:], opts)
			if err != nil {
				return err
			}
			return printReports(f, report, []Report{report})
		},
	}
	cmd.Flags().StringVar(&opts.username, "username", "", `account on that machine, or DOMAIN\account`)
	cmd.Flags().BoolVar(&opts.passwordStdin, "password-stdin", false, "read the password from standard input")
	cmd.Flags().BoolVar(&opts.once, "once", false, "connect now, but not at login")
	return cmd
}

func newStatusCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "status [machine]",
		Short: "Show the connected folders and what stops the rest",
		Example: `  hsulab connect smb status
  hsulab connect smb status nas`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := newDeps(f)
			if err != nil {
				return err
			}
			ref := ""
			if len(args) == 1 {
				ref = machineRef(args[0])
			}
			reports, err := d.status(cmd.Context(), ref)
			if err != nil {
				return err
			}
			if len(reports) == 0 {
				cmdutil.Status(f.IOStreams, "%s", msg.T("nothing_set_up"))
			}
			return printReports(f, reports, reports)
		},
	}
}

func newUninstallCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall <machine>",
		Short: "Disconnect a machine's folders and forget the password",
		Long: `Disconnects the folders that setup connected, stops connecting them at login and deletes the password
setup stored. Files on the machine, and folders or passwords you added yourself, stay.`,
		Example: `  hsulab connect smb uninstall nas`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := newDeps(f)
			if err != nil {
				return err
			}
			report, err := d.uninstall(cmd.Context(), machineRef(args[0]))
			if err != nil {
				return err
			}
			return printReports(f, report, []Report{report})
		},
	}
}

// newMountCmd is the login connection: the login item runs it.
func newMountCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use: "mount", Short: "Connect the folders that are missing (run by the login item)", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			d, err := newDeps(f)
			if err != nil {
				return err
			}
			return d.mountMissing(cmd.Context(), func(ctx context.Context, wait time.Duration) error {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(wait):
					return nil
				}
			})
		},
	}
}

// newSystemCmd is the root step of setup and uninstall on a Linux server. It prints a rootResult, errors included.
func newSystemCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use: "system", Short: "Change this computer's mounts (run by setup through sudo)", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if os.Geteuid() != 0 {
				return clierr.UsageError("%s", msg.T("system_only"))
			}
			var req rootRequest
			dec := json.NewDecoder(io.LimitReader(f.IOStreams.In, 1<<20))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&req); err != nil {
				return clierr.UsageError("%s", msg.T("bad_request", "json"))
			}
			res, err := systemRoot().do(cmd.Context(), req)
			if err != nil {
				res = res.with(err)
			}
			return json.NewEncoder(f.IOStreams.Out).Encode(res)
		},
	}
}

// printReports prints value; the table shows one line per folder and each problem with its next step.
func printReports(f *cmdutil.Factory, value any, reports []Report) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(value, func(t *output.Table) {
		for _, r := range reports {
			switch r.Action {
			case actionRemoved:
				t.Row("✓", r.Machine, msg.T("removed"))
			case actionNone:
				t.Row("✗", r.Machine, msg.T("not_set_up", r.Machine))
			}
			for _, folder := range r.Folders {
				mark := "✓"
				if !folder.Mounted {
					mark = "✗"
				}
				t.Row(mark, r.Machine+"/"+folder.Name, folder.Path)
			}
			if r.Problem != nil && r.Action != actionNone {
				t.Row("!", r.Machine, r.Problem.Message)
			}
			if r.Problem != nil && r.Problem.Hint != "" {
				t.Row("", "", r.Problem.Hint)
			}
		}
	})
}

// Open connects the folders of a machine when needed and returns their paths, for `hsulab connect open`.
func Open(ctx context.Context, f *cmdutil.Factory, machine string) ([]string, error) {
	d, err := newDeps(f)
	if err != nil {
		return nil, err
	}
	to, err := d.target(ctx, machine)
	if err != nil {
		return nil, err
	}
	st, err := loadState(d.statePath)
	if err != nil {
		return nil, err
	}
	e := st.find(machine)
	var report Report
	if e != nil && e.Method == d.mount.method() && d.leadsTo(e, to) {
		report = d.report(ctx, actionStatus, e)
	}
	ready := len(report.Folders) > 0
	for _, folder := range report.Folders {
		ready = ready && folder.Mounted
	}
	if !ready {
		opts := setupOptions{once: e != nil && !e.Autostart}
		if report, err = d.setup(ctx, machine, nil, opts); err != nil {
			return nil, err
		}
	}
	var paths []string
	for _, folder := range report.Folders {
		paths = append(paths, folder.Path)
	}
	return paths, nil
}
