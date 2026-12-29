package daemoncmd

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sysaccount"
)

func newHandoffCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use: "handoff <local-user>", Short: "Transfer local daemon access in place (administrator, interactive)",
		Long: "Changes the OS account allowed to use this machine's Connect network access. Restarts hsulabd. Does not transfer Portal ownership, signing credentials or remote SSH mappings. Use the new account's own login and hsulab connect ssh setup afterwards.",
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			h, err := hostFor()
			if err != nil {
				return err
			}
			if !f.IOStreams.CanPrompt() {
				return clierr.UsageError("handoff requires an interactive administrator terminal")
			}
			if !h.Elevated() {
				if h.GOOS == "windows" {
					return elevationError(h.GOOS, "hsulab daemon handoff <local-user>")
				}
				return sudoReexec(f.IOStreams.ErrOut, []string{"daemon", "handoff", "--", args[0]})
			}
			target, err := localOwner(args[0])
			if err != nil {
				return err
			}
			l := layoutFor(h)
			settings, err := core.OpenSettings(l.SettingsPath())
			if err != nil {
				return err
			}
			before := settings.Get()
			if before.OwnerAccount == "" || before.MachineID == "" || !fileExists(l.BinaryPath) {
				return clierr.UsageError("no enrolled system daemon found")
			}
			if ownerOf(before) == target {
				return printResult(f, map[string]any{"changed": false}, "Local owner unchanged")
			}
			mgr, err := service.NewManager(l, service.Host{Run: h.Run, Elevated: h.Elevated})
			if err != nil {
				return err
			}
			question := fmt.Sprintf("Transfer local Connect and Mesh access on %q from %q to %q? This interrupts active connections. Existing Portal sessions and remote SSH logins are unchanged. / 交接本機管理權與 Mesh 存取並重啟服務？", before.MachineName, before.OwnerAccount, target.Account)
			if err := cmdutil.ConfirmCtx(cmd.Context(), f.IOStreams, false, question); err != nil {
				return err
			}
			stop, start := mgr.Backend.Stop, mgr.Backend.Start
			if h.GOOS == "darwin" {
				// A TERM alone races launchd KeepAlive. Unload the job without deleting its definition.
				stop = func(ctx context.Context) error {
					return h.Run(ctx, "launchctl", "bootout", "system/"+service.LaunchdLabel)
				}
				start = func(ctx context.Context) error {
					return h.Run(ctx, "launchctl", "bootstrap", "system", l.DefinitionPath)
				}
			}
			if err := handoff(l, before, target, stop, start); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 12*time.Second)
			defer cancel()
			for {
				var status localapi.Status
				if localapi.NewClient(l.Endpoint).Get(ctx, "status", &status) == nil && status.MachineID == before.MachineID {
					return printResult(f, map[string]any{"changed": true, "owner": target.Account, "machineId": status.MachineID}, "Local access transferred. As the new account, use your own hsulab auth login and hsulab connect ssh setup.")
				}
				select {
				case <-ctx.Done():
					return errors.New("local account changed but daemon readiness is unconfirmed; check hsulab daemon status under the new account")
				case <-time.After(300 * time.Millisecond):
				}
			}
		},
	}
}

func localOwner(name string) (OwnerIdentity, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return OwnerIdentity{}, err
	}
	if runtime.GOOS == "windows" {
		if !strings.HasPrefix(u.Uid, "S-1-5-21-") && !strings.HasPrefix(u.Uid, "S-1-12-1-") {
			return OwnerIdentity{}, clierr.UsageError("choose a Windows user account")
		}
		return OwnerIdentity{Account: u.Username, UID: -1, SID: u.Uid}, nil
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil || uid <= 0 || sysaccount.IsSystem(u.Username) {
		return OwnerIdentity{}, clierr.UsageError("choose a regular local user")
	}
	return OwnerIdentity{Account: u.Username, UID: uid}, nil
}

func ownerOf(s core.Settings) OwnerIdentity {
	return OwnerIdentity{Account: s.OwnerAccount, UID: s.OwnerUID, SID: s.OwnerSID}
}

func handoff(l service.Layout, before core.Settings, target OwnerIdentity, stop, start func(context.Context) error) error {
	// Once stopped, finish recovery even when the interactive caller cancels.
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := stop(ctx); err != nil {
		return err
	}
	read, err := core.OpenSettings(l.SettingsPath())
	if err == nil {
		current := read.Get()
		if ownerOf(current) != ownerOf(before) || current.MachineID != before.MachineID || current.OwnerUserID != before.OwnerUserID {
			err = errors.New("enrollment changed during confirmation")
		} else {
			err = recordOwner(l, target)
		}
	}
	if err != nil {
		return errors.Join(err, start(ctx))
	}
	if err = start(ctx); err != nil {
		rollback := recordOwner(l, ownerOf(before))
		return errors.Join(err, rollback, start(ctx))
	}
	return nil
}
