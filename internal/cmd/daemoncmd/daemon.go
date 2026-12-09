// Package daemoncmd implements `hsulab daemon`: installing hsulabd as a system service, its
// status, and the local operations the enrollment flow uses (identity, genesis).
package daemoncmd

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// NewCmd returns `hsulab daemon`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Install and inspect the hsulabd machine service",
		Long: `hsulabd is the machine daemon of HsuLab Connect. It runs as a system service (launchd on
macOS, systemd on Linux, a Windows service) and keeps one connection to the relay. Installing it
needs administrator rights: Unix asks for sudo, Windows needs an elevated PowerShell.

The daemon's key and policy live in /var/lib/hsulabd (macOS and Linux) or ProgramData\\hsulabd
(Windows) and are root-only. The local API accepts only the owner's account and administrators.`,
	}
	cmd.AddCommand(newInstallCmd(f), newUninstallCmd(f), newStatusCmd(f), newIdentityCmd(f), newGenesisCmd(f), newRunCmd(), newResetLockSignCmd(f))
	return cmd
}

func newInstallCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	var portal string
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install hsulabd as a system service and start it",
		Long: `Copies this hsulab binary to the system location, creates the daemon's state directory,
records you as the owner, and registers the service so it starts at boot. Nothing is enrolled
until you run ` + "`hsulab machine add`" + `.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := hostFor()
			if err != nil {
				return err
			}
			layout := layoutFor(h)
			if _, err := verifierFor(portal); err != nil {
				return &clierr.Error{Exit: clierr.ExitInvalid, Code: "bad_portal", Message: err.Error()}
			}
			if !h.Elevated() {
				args := []string{"daemon", "install"}
				if yes {
					args = append(args, "--yes")
				}
				if portal != "" {
					args = append(args, "--portal", portal)
				}
				if h.GOOS == "windows" {
					return elevationError(h.GOOS, "hsulab "+strings.Join(args, " "))
				}
				if err := sudoReexec(f.IOStreams.ErrOut, args); err != nil {
					return elevatedRunError(err, h.GOOS, args)
				}
				return nil
			}
			cmdutil.Status(f.IOStreams, "%s", msg.T("install_plan", layout.BinaryPath, layout.StateDir, h.Owner.Account))
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_install")); err != nil {
				return err
			}
			exe, err := os.Executable()
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			if err := os.MkdirAll(layout.StateDir, 0o700); err != nil {
				return err
			}
			ledger := service.NewLedger(layout.LedgerPath())
			if err := ledger.Add(service.LedgerEntry{Kind: service.KindFile, Path: layout.StateDir}); err != nil {
				return err
			}
			if err := recordPortal(layout, portal); err != nil {
				return err
			}
			if err := recordOwner(layout, h.Owner); err != nil {
				return err
			}
			mgr, err := service.NewManager(layout, service.Host{Elevated: h.Elevated, Run: h.Run})
			if err != nil {
				return err
			}
			entries, err := mgr.Install(ctx, exe, "HsuLab machine daemon (hsulabd)")
			if lerr := ledger.Add(entries...); lerr != nil {
				return errors.Join(err, lerr)
			}
			if err != nil {
				return &clierr.Error{Exit: clierr.ExitError, Code: "install_failed", Message: msg.T("install_failed", err), Err: err}
			}
			return printResult(f, map[string]any{"installed": true, "binary": layout.BinaryPath, "stateDir": layout.StateDir, "owner": h.Owner.Account}, msg.T("installed", h.Owner.Account))
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.Flags().StringVar(&portal, "portal", "", "Portal origin this daemon trusts (default: production); set once at install")
	return cmd
}

func newUninstallCmd(f *cmdutil.Factory) *cobra.Command {
	var yes, purge bool
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop and remove the hsulabd service",
		Long: `Stops the service and removes its definition and binary. The machine key and policy stay
unless --purge is given: then everything the daemon created is removed (its keys, policy and
ledger entries). Local accounts the daemon created are never deleted by this command.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := hostFor()
			if err != nil {
				return err
			}
			layout := layoutFor(h)
			if !h.Elevated() {
				args := []string{"daemon", "uninstall"}
				if yes {
					args = append(args, "--yes")
				}
				if purge {
					args = append(args, "--purge")
				}
				if h.GOOS == "windows" {
					return elevationError(h.GOOS, "hsulab "+strings.Join(args, " "))
				}
				if err := sudoReexec(f.IOStreams.ErrOut, args); err != nil {
					return elevatedRunError(err, h.GOOS, args)
				}
				return nil
			}
			question := msg.T("confirm_uninstall")
			if purge {
				question = msg.T("confirm_purge")
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, question); err != nil {
				return err
			}
			mgr, err := service.NewManager(layout, service.Host{Elevated: h.Elevated, Run: h.Run})
			if err != nil {
				return err
			}
			if err := mgr.Uninstall(cmd.Context()); err != nil {
				return &clierr.Error{Exit: clierr.ExitError, Code: "uninstall_failed", Message: err.Error(), Err: err}
			}
			ledger := service.NewLedger(layout.LedgerPath())
			if purge {
				// The state directory holds the key, so keys go too; the ledger goes with it.
				if err := os.RemoveAll(layout.StateDir); err != nil {
					return err
				}
			} else if err := dropUninstalled(ledger, layout); err != nil {
				return err
			}
			return printResult(f, map[string]any{"uninstalled": true, "purged": purge}, msg.T("uninstalled"))
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.Flags().BoolVar(&purge, "purge", false, "also delete the machine key, policy and ledger")
	return cmd
}

func newStatusCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show whether hsulabd is running and connected",
		Long: `Shows whether hsulabd runs and is connected, the administrator roster version, and when Portal's
directory was last refreshed. A directory older than ten minutes is marked stale. --output json includes
rosterVersion, rosterState (verified, legacy, invalid or conflict) and directoryRefreshedAt.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := hostFor()
			if err != nil {
				return err
			}
			layout := layoutFor(h)
			var st localapi.Status
			client := localapi.NewClient(layout.Endpoint)
			if err := client.Get(cmd.Context(), "status", &st); err != nil {
				installed := fileExists(layout.BinaryPath)
				return printResult(f, map[string]any{"running": false, "installed": installed, "reason": err.Error()},
					map[bool]string{true: msg.T("installed_not_running"), false: msg.T("not_installed")}[installed])
			}
			return printResult(f, st, msg.T("status_line", st.DaemonVersion, boolText(st.Connected)), statusFields(st, time.Now())...)
		},
	}
}

// directoryStaleAfter is how old the directory snapshot may be before `daemon status` marks it stale. It is the same
// ten minutes after which the daemon logs that its directory is not refreshed.
const directoryStaleAfter = 10 * time.Minute

// statusFields are the roster version and the directory's last refresh, as rows under the status line. now is the
// clock the relative time is taken from.
func statusFields(st localapi.Status, now time.Time) [][2]string {
	return [][2]string{
		{msg.T("label_roster_version"), rosterText(st)},
		{msg.T("label_last_update"), refreshText(st.DirectoryRefreshedAt, now)},
	}
}

func rosterText(st localapi.Status) string {
	switch st.RosterState {
	case directory.RosterVerified:
		return msg.T("roster_version", st.RosterVersion)
	case directory.RosterLegacy:
		return msg.T("roster_legacy")
	case directory.RosterInvalid:
		return msg.T("roster_invalid")
	case directory.RosterConflict:
		return msg.T("roster_conflict")
	}
	return msg.T("roster_unknown")
}

// refreshText is the relative age of the last accepted snapshot, with the stale warning when it is older than
// directoryStaleAfter.
func refreshText(at string, now time.Time) string {
	if at == "" {
		return msg.T("not_received")
	}
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return at
	}
	age := now.Sub(t)
	text := relativeText(age)
	if age > directoryStaleAfter {
		text = msg.T("refresh_stale", text, int(directoryStaleAfter/time.Minute))
	}
	return text
}

// relativeText renders an age in the largest whole unit. A negative age (a clock that stepped back) reads as just now.
func relativeText(age time.Duration) string {
	switch {
	case age < time.Minute:
		return msg.T("ago_just_now")
	case age < time.Hour:
		return msg.T("ago_minutes", int(age/time.Minute))
	case age < 24*time.Hour:
		return msg.T("ago_hours", int(age/time.Hour))
	default:
		return msg.T("ago_days", int(age/(24*time.Hour)))
	}
}

func newIdentityCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:    "identity",
		Short:  "Print the machine's public keys (used by machine add --ssh)",
		Hidden: false,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := hostFor()
			if err != nil {
				return err
			}
			var id localapi.Identity
			if err := localapi.NewClient(layoutFor(h).Endpoint).Get(cmd.Context(), "identity", &id); err != nil {
				return &clierr.Error{Exit: clierr.ExitNotFound, Code: "daemon_not_running", Message: msg.T("not_running"), Hint: installHint(h.GOOS), Err: err}
			}
			return printResult(f, id, msg.T("machine_key", id.MachineKeyID))
		},
	}
}

func newGenesisCmd(f *cmdutil.Factory) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "genesis",
		Short: "Pin the enrolling signers and accept the first machine policy",
		Long: `Reads {"signers": [...], "envelope": {...}} from --file or stdin and gives it to hsulabd.
It works once per machine. ` + "`hsulab machine add --ssh`" + ` calls it over SSH.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := hostFor()
			if err != nil {
				return err
			}
			if !h.Elevated() {
				return elevationError(h.GOOS, "hsulab daemon genesis")
			}
			var data []byte
			if file == "" || file == "-" {
				data, err = io.ReadAll(io.LimitReader(f.IOStreams.In, 1<<20))
			} else {
				data, err = os.ReadFile(filepath.Clean(file))
			}
			if err != nil {
				return err
			}
			var req localapi.GenesisRequest
			if err := json.Unmarshal(data, &req); err != nil {
				return clierr.UsageError("%s", msg.T("bad_genesis", err))
			}
			body, err := core.GenesisJSON(req.Signers, req.Envelope, req.MachineProof)
			if err != nil {
				return err
			}
			var out map[string]uint64
			if err := localapi.NewClient(layoutFor(h).Endpoint).Post(cmd.Context(), "genesis", body, &out); err != nil {
				return &clierr.Error{Exit: clierr.ExitInvalid, Code: "genesis_rejected", Message: err.Error()}
			}
			return printResult(f, out, msg.T("policy_accepted", uintText(out["version"])))
		},
	}
	cmd.Flags().StringVar(&file, "file", "-", "JSON request file, or - for stdin")
	return cmd
}

// printResult renders value as JSON or table, with a one-line human summary.
// printResult prints value; the table shows the summary line and then any extra rows.
func printResult(f *cmdutil.Factory, value any, summary string, rows ...[2]string) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(value, func(t *output.Table) {
		t.Field(msg.T("label_result"), summary)
		for _, row := range rows {
			t.Field(row[0], row[1])
		}
	})
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func boolText(b bool) string {
	if b {
		return msg.T("yes")
	}
	return msg.T("no")
}

func uintText(v uint64) string { return strconv.FormatUint(v, 10) }

// newRunCmd is the hidden service entry point. Without a service manager (a container), it is started by hand;
// --portal then records the Portal origin that `daemon install --portal` would have recorded.
func newRunCmd() *cobra.Command {
	var portal string
	cmd := &cobra.Command{
		Use:    "run",
		Short:  "Run hsulabd in the foreground (used by the service manager)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := hostFor()
			if err != nil {
				return err
			}
			if portal != "" {
				if _, err := verifierFor(portal); err != nil {
					return &clierr.Error{Exit: clierr.ExitInvalid, Code: "bad_portal", Message: err.Error()}
				}
				if err := recordPortal(layoutFor(h), portal); err != nil {
					return err
				}
			}
			return serviceMain(cmd.Context(), func(ctx context.Context) error {
				return runDaemon(ctx, h, layoutFor(h), newLogger())
			})
		},
	}
	cmd.Flags().StringVar(&portal, "portal", "", "Portal origin this daemon trusts, recorded before it starts (default: the recorded one, else production)")
	return cmd
}

// recordOwner writes the owner into the settings file, keeping any enrollment already there.
func recordOwner(layout service.Layout, owner OwnerIdentity) error {
	st, err := core.OpenSettings(layout.SettingsPath())
	if err != nil {
		return err
	}
	return st.Update(func(s *core.Settings) {
		s.OwnerAccount, s.OwnerUID, s.OwnerSID = owner.Account, owner.UID, owner.SID
		s.AutoUpdate = true
	})
}

// recordPortal stores the Portal origin the daemon trusts. An empty origin keeps the stored one (a reinstall
// without --portal does not silently return to production).
func recordPortal(layout service.Layout, origin string) error {
	if origin == "" {
		return nil
	}
	st, err := core.OpenSettings(layout.SettingsPath())
	if err != nil {
		return err
	}
	return st.Update(func(s *core.Settings) { s.PortalOrigin = origin })
}

// dropUninstalled removes the ledger entries that uninstall just undid (binary and definition).
func dropUninstalled(ledger *service.Ledger, layout service.Layout) error {
	entries, err := ledger.Entries()
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Kind == service.KindService || (e.Kind == service.KindFile && (e.Path == layout.BinaryPath || e.Path == layout.DefinitionPath)) {
			if err := ledger.Drop(e); err != nil {
				return err
			}
		}
	}
	return nil
}
