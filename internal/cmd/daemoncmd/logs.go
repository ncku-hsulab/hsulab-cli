package daemoncmd

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
	"github.com/ncku-hsulab/hsulab-cli/internal/logging"
	"github.com/ncku-hsulab/hsulab-cli/internal/rotlog"
)

// openDaemonLog returns the daemon's logger and a close function. Where the platform has no bounded log sink (macOS,
// Windows) the daemon writes its own capped file (rotlog). Linux keeps stderr, which journald bounds. The level is the
// setting from `hsulab daemon log-level`, warn by default.
func openDaemonLog(layout service.Layout, settings *core.SettingsStore) (*slog.Logger, func(), error) {
	level, err := logging.ParseLevel(settings.Get().LogLevel)
	if err != nil {
		level = logging.DefaultLevel
	}
	if layout.LogPath == "" {
		return logging.New(os.Stderr, level), func() {}, nil
	}
	if err := os.MkdirAll(filepath.Dir(layout.LogPath), 0o755); err != nil { //nolint:gosec // the log directory is readable for `hsulab daemon status`
		return nil, nil, err
	}
	w, err := rotlog.Open(layout.LogPath, rotlog.Options{Mode: 0o644})
	if err != nil {
		return nil, nil, err
	}
	return logging.New(w, level), func() { _ = w.Close() }, nil
}

// newInstallLog reports install-time steps on stderr; warnings only, like the daemon.
func newInstallLog() *slog.Logger { return logging.New(os.Stderr, logging.DefaultLevel) }

// logLocation is where the daemon's log is for people reading it.
func logLocation(layout service.Layout) string {
	if layout.LogPath == "" {
		return "journalctl -u " + service.SystemdUnit
	}
	return layout.LogPath
}

// reconcileInstall brings the installed system in line with this release: the service definition, the command on
// PATH, the legacy unbounded log, and the owner's own copy of the binary. It runs at install and at every daemon start,
// so an automatic update takes effect without a reinstall. Problems are logged, not fatal: the daemon still runs.
func reconcileInstall(ctx context.Context, layout service.Layout, mgr *service.Manager, owner OwnerIdentity, log *slog.Logger) {
	if changed, err := mgr.Reconcile(ctx, service.DaemonSpec(layout)); err != nil {
		log.Warn("service definition not reconciled", "error", err)
	} else if changed {
		log.Info("service definition rewritten; it takes effect at the next load (reboot or reinstall)", "path", layout.DefinitionPath)
	}
	if removed, err := service.RemoveLegacyLog(layout); err != nil {
		log.Warn("legacy log not removed", "path", layout.LegacyLogPath, "error", err)
	} else if removed {
		log.Info("removed the legacy unbounded log", "path", layout.LegacyLogPath)
	}
	if _, err := service.EnsureCommandLink(layout); err != nil {
		log.Warn("command link not in place", "path", layout.CommandLinkPath, "error", err)
	}
	if owner.UID <= 0 {
		return
	}
	home, err := ownerHome(owner)
	if err != nil {
		log.Warn("owner's home not found; their hsulab copy is not linked", "error", err)
		return
	}
	if home == "" {
		return
	}
	if changed, err := service.LinkUserCopy(layout.BinaryPath, home, owner.UID); err != nil {
		log.Warn("owner's hsulab copy not linked", "error", err)
	} else if changed {
		log.Info("owner's hsulab copy now links to the daemon's binary")
	}
}

// newLogLevelCmd is `hsulab daemon log-level`: the one setting for hsulabd's log level. Warn is the default; info
// shows routine events, debug shows everything (use it briefly for support).
func newLogLevelCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "log-level <debug|info|warn|error|default>",
		Short: "Set how much hsulabd writes to its log, then restart it",
		Long: `Sets the daemon's log level and restarts the service so it applies. The default is warn, which
keeps routine events (sessions, path changes, update checks) out of the log. Use info or debug only for
a short time: a busy machine writes a lot at debug. The log keeps at most about 8 MB (four 2 MB files) on
macOS and Windows; on Linux journald keeps it. Pass default to go back to warn.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			level := args[0]
			if level == "default" {
				level = ""
			}
			if _, err := logging.ParseLevel(level); err != nil {
				return clierr.UsageError("%s", err.Error())
			}
			h, err := hostFor()
			if err != nil {
				return err
			}
			layout := layoutFor(h)
			if !h.Elevated() {
				args := []string{"daemon", "log-level", args[0]}
				if h.GOOS == "windows" {
					return elevationError(h.GOOS, "hsulab "+strings.Join(args, " "))
				}
				if err := sudoReexec(f.IOStreams.ErrOut, args); err != nil {
					return elevatedRunError(err, h.GOOS, args)
				}
				return nil
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, "Restart hsulabd with log level "+args[0]+"?"); err != nil {
				return err
			}
			settings, err := core.OpenSettings(layout.SettingsPath())
			if err != nil {
				return err
			}
			if err := settings.Update(func(s *core.Settings) { s.LogLevel = level }); err != nil {
				return err
			}
			mgr, err := service.NewManager(layout, service.Host{Elevated: h.Elevated, Run: h.Run})
			if err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
			defer cancel()
			restartErr := mgr.Backend.Start(ctx)
			result := map[string]any{"logLevel": nonEmpty(level), "restarted": restartErr == nil}
			if restartErr != nil {
				return printResult(f, result, "log level saved; restart hsulabd to apply it: "+restartErr.Error())
			}
			return printResult(f, result, "log level "+nonEmpty(level)+"; hsulabd restarted")
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func nonEmpty(level string) string {
	if level == "" {
		return "warn"
	}
	return level
}
