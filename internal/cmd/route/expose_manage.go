package route

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/agentunit"
	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/logging"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
	"github.com/ncku-hsulab/hsulab-cli/internal/rotlog"
)

// exposureView is one of this computer's exposures, with what the Portal says about it.
type exposureView struct {
	exposeRecord
	// Lease is the Portal's view; null when the Portal could not be asked or the route is gone.
	Lease *portal.AppRouteLease `json:"lease"`
	// RouteFound is false when the Portal no longer lists the route; null when not checked.
	RouteFound *bool `json:"routeFound"`
}

func newExposeListCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List this computer's exposures (running temporary ones and services)",
		Long: `List the routes this computer exposes: temporary ones whose ` + "`hsulab service`" + ` is still
running, and services kept by a background agent. When signed in, each entry also shows the
Portal's view (last seen, or that the route is gone).`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			records, err := loadRecords()
			if err != nil {
				return err
			}
			views := make([]exposureView, len(records))
			for i, r := range records {
				views[i] = exposureView{exposeRecord: r}
			}
			if len(views) > 0 {
				attachPortalState(cmd.Context(), f, views)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"exposures": views}, func(t *output.Table) {
				t.Header(msg.T("col_name"), msg.T("col_kind"), "URL", msg.T("col_upstream"), msg.T("col_status"))
				for _, v := range views {
					t.Row(agentLabel(v.Hostname), v.Kind, v.URL, v.Upstream, exposureStatus(v))
				}
			})
		},
	}
}

// attachPortalState adds the Portal's lease view; failures leave the local view alone.
func attachPortalState(ctx context.Context, f *cmdutil.Factory, views []exposureView) {
	client, err := f.Portal()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	overview, err := service{client: client}.overview(ctx)
	if err != nil {
		return
	}
	byID := map[string]portal.AppRoute{}
	for _, r := range overview.Routes {
		byID[r.Id.String()] = r
	}
	for i := range views {
		route, ok := byID[views[i].RouteID]
		views[i].RouteFound = &ok
		if ok {
			views[i].Lease = route.Lease
		}
	}
}

func exposureStatus(v exposureView) string {
	switch {
	case v.RouteFound != nil && !*v.RouteFound:
		return msg.T("status_route_gone")
	case v.Kind == kindTemporary:
		return msg.T("status_running", v.PID)
	case v.Lease != nil && v.Lease.LastSeenAt != nil:
		return msg.T("status_last_seen", v.Lease.LastSeenAt.Local().Format("2006-01-02 15:04"))
	}
	return "installed"
}

func newExposeStopCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "stop <name|id>",
		Short: "Delete an exposure's route and stop it on this computer",
		Long: `Delete the route of one of this computer's exposures (by name, hostname or route ID, as
` + "`hsulab service list`" + ` shows) and stop it: a running temporary exposure stops as on Ctrl-C;
a service's background agent is stopped and uninstalled. Asks first unless --yes is given.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			record, err := findRecord(args[0])
			if err != nil {
				return err
			}
			question := msg.T("confirm_stop", record.URL)
			if record.Kind == kindService {
				question = msg.T("confirm_stop_service", record.URL)
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, question); err != nil {
				return err
			}
			if err := stopExposure(cmd.Context(), f, record); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			result := map[string]any{"stopped": true, "routeId": record.RouteID, "hostname": record.Hostname, "kind": record.Kind}
			return printer.Print(result, func(t *output.Table) {
				t.Field(msg.T("label_stopped"), record.URL)
				t.Field(msg.T("label_kind"), record.Kind)
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func findRecord(name string) (*exposeRecord, error) {
	records, err := loadRecords()
	if err != nil {
		return nil, err
	}
	name = strings.ToLower(strings.TrimSpace(name))
	for i, r := range records {
		if strings.EqualFold(r.RouteID, name) || strings.EqualFold(r.Hostname, name) {
			return &records[i], nil
		}
	}
	// A bare name: labels repeat across zones (notebook.apps and notebook.<you>.apps).
	var matches []int
	for i, r := range records {
		if agentLabel(r.Hostname) == name {
			matches = append(matches, i)
		}
	}
	if len(matches) == 1 {
		return &records[matches[0]], nil
	}
	if len(matches) > 1 {
		hosts := make([]string, len(matches))
		for i, m := range matches {
			hosts[i] = records[m].Hostname
		}
		return nil, &clierr.Error{
			Exit: clierr.ExitUsage, Code: "ambiguous", Message: msg.T("ambiguous_route", name, len(matches)),
			Hint: msg.T("hint_ambiguous_route", strings.Join(hosts, ", ")), Details: map[string]any{"hostnames": hosts},
		}
	}
	return nil, &clierr.Error{
		Exit: clierr.ExitNotFound, Code: "not_found",
		Message: msg.T("no_exposure", name),
		Hint:    msg.T("hint_no_exposure"),
	}
}

func stopExposure(ctx context.Context, f *cmdutil.Factory, r *exposeRecord) error {
	if r.Kind == kindTemporary && processAlive(r.PID) {
		// The running command deletes its own route, as on Ctrl-C.
		if interruptProcess(r.PID) == nil && waitGone(ctx, r.RouteID, stopTimeout+5*time.Second) {
			return nil
		}
	}
	client, err := f.Portal()
	if err != nil {
		return err
	}
	if err := (service{client: client}).remove(ctx, r.RouteID, false); err != nil && !api.IsCode(err, "not_found") {
		return err
	}
	unpublish(ctx, f, r.Connect, r.Hostname)
	if r.Kind == kindService && r.Agent != nil {
		host, err := currentAgentHost()
		if err != nil {
			return err
		}
		if err := host.Uninstall(ctx, r.Agent, false); err != nil {
			return &clierr.Error{Exit: clierr.ExitError, Code: "agent_uninstall_failed", Message: msg.T("agent_uninstall_failed", err), Err: err}
		}
	}
	return removeRecord(r.RouteID)
}

// waitGone waits for a temporary exposure's record to disappear (its process deleted the route).
func waitGone(ctx context.Context, routeID string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := loadRecord(routeID); errors.Is(err, os.ErrNotExist) {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(200 * time.Millisecond):
		}
	}
	return false
}

// ── Background agent (`hsulab service agent`, run by launchd/systemd/Task Scheduler) ──

func newExposeAgentCmd(f *cmdutil.Factory) *cobra.Command {
	var (
		target  exposeTarget
		host    string
		logFile string
	)
	cmd := &cobra.Command{
		Use:    "agent",
		Short:  "Keep a service route's last-seen time current (run by the background agent)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			addr, err := netip.ParseAddr(host)
			if err != nil || target.routeID == "" || target.port < 1 || target.port > 65535 {
				return clierr.UsageError("--route, --host (an IP address) and --port are required")
			}
			target.host = addr
			// An agent created by an earlier release has no --log-file and its launchd output goes to an unbounded
			// file. This process writes to its own capped log from now on, whatever its definition says.
			if h, err := currentAgentHost(); err == nil && logFile == "" {
				logFile = h.unitFor(target.hostname).Log
			}
			log := f.IOStreams.ErrOut
			if logFile != "" {
				agentunit.DetachConsole()
				// The same capped log as hsulabd (rotlog): a runaway agent cannot fill the disk.
				file, err := rotlog.Open(logFile, rotlog.Options{})
				if err != nil {
					return err
				}
				defer func() { _ = file.Close() }()
				log = file
			}
			// This process is the new code after an update; its own definition may be an earlier release's. It is
			// rewritten here and takes effect at the agent's next load.
			if _, err := refreshOwnDefinition(target); err != nil {
				logging.New(log, logging.DefaultLevel).Warn("agent definition not refreshed", "error", err.Error())
			}
			return runAgent(cmd.Context(), f, target, log)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&target.routeID, "route", "", "route ID")
	flags.StringVar(&target.hostname, "hostname", "", "route hostname, for messages")
	flags.StringVar(&host, "host", "", "upstream IP address")
	flags.IntVar(&target.port, "port", 0, "upstream port")
	flags.StringVar(&logFile, "log-file", "", "write messages to this capped log file instead of stderr")
	return cmd
}

// runAgent reports "last seen" until the route is gone, then uninstalls itself. Sign-in and
// network problems are logged and retried with backoff; nothing is removed locally until the
// Portal confirms the route is gone.
func runAgent(ctx context.Context, f *cmdutil.Factory, target exposeTarget, log io.Writer) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	level, err := logging.ParseLevel(os.Getenv(logging.EnvLevel))
	if err != nil {
		level = logging.DefaultLevel
	}
	logger := logging.New(log, level)
	// say reports routine state (started, service up, stopped): info, written only at info or debug. warn reports
	// problems the operator should see; identical repeats are collapsed by the logger.
	say := func(format string, args ...any) { logger.Info(fmt.Sprintf(format, args...)) }
	warn := func(format string, args ...any) { logger.Warn(fmt.Sprintf(format, args...)) }
	say("%s", msg.T("agent_started", target.hostname, target.routeID))
	watch := &portWatch{target: target, local: true, say: say}
	watch.check(ctx)

	wait := time.Duration(0)
	failures := 0
	ports := time.NewTicker(portCheck)
	defer ports.Stop()
	for {
		timer := time.NewTimer(wait)
	waiting:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				say("%s", msg.T("agent_stopping"))
				return nil
			case <-ports.C:
				watch.check(ctx)
			case <-timer.C:
				break waiting
			}
		}
		err := agentBeat(ctx, f, target.routeID)
		var gone *routeGoneError
		switch {
		case errors.As(err, &gone):
			say("%s", msg.T("agent_removing", capitalize(gone.describe())))
			return uninstallSelf(ctx, f, target, say)
		case ctx.Err() != nil:
			continue
		case err != nil:
			failures++
			wait = agentBackoff(err, failures)
			e := clierr.AsError(err)
			if e.Exit == clierr.ExitAuth {
				warn("%s", msg.T("agent_signin_problem", e.Code, wait))
			} else {
				warn("%s", msg.T("agent_report_failed", e.Error(), wait))
			}
		default:
			if failures > 0 {
				say("%s", msg.T("agent_reporting_again"))
			}
			failures, wait = 0, serviceHeartbeat
		}
	}
}

func agentBeat(ctx context.Context, f *cmdutil.Factory, routeID string) error {
	client, err := f.Portal()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return service{client: client}.heartbeat(ctx, routeID)
}

// agentBackoff doubles the wait after each failure: from the heartbeat interval up to 10
// minutes for network problems, and from one minute up to 30 for sign-in problems.
func agentBackoff(err error, failures int) time.Duration {
	start, limit := serviceHeartbeat/2, 10*time.Minute
	if clierr.AsError(err).Exit == clierr.ExitAuth {
		start, limit = time.Minute, 30*time.Minute
	}
	wait := start
	for i := 1; i < failures && wait < limit; i++ {
		wait *= 2
	}
	return min(wait, limit)
}

// uninstallSelf removes this agent's record and definition once the route is gone.
func uninstallSelf(ctx context.Context, f *cmdutil.Factory, target exposeTarget, say func(string, ...any)) error {
	host, err := currentAgentHost()
	if err != nil {
		return err
	}
	unit := host.unitFor(target.hostname)
	if r, err := loadRecord(target.routeID); err == nil {
		if r.Agent != nil {
			unit = r.Agent
		}
		if r.Connect != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
			if err := unpublishService(cleanup, f, *r.Connect, r.Hostname); err != nil {
				say("%s", msg.T("connect_unpublish_failed", r.Connect.Service, r.Connect.MachineName, clierr.AsError(err).Error()))
			}
			cancel()
		}
	}
	_ = removeRecord(target.routeID)
	if err := host.Uninstall(context.WithoutCancel(ctx), unit, true); err != nil {
		say("%s", msg.T("agent_remove_failed", unit.Path, err))
		return err
	}
	say("%s", msg.T("agent_removed", unit.Manager, unit.Name))
	return nil
}
