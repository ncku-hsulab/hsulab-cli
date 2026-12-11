package connectcmd

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/agentunit"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/logging"
	"github.com/ncku-hsulab/hsulab-cli/internal/rotlog"
)

const (
	// agentPoll is how often the agent checks whether connect-ports.json changed. The check is a stat, not a read.
	agentPoll = 2 * time.Second
	// retryMin and retryMax bound the wait between attempts to keep one port open.
	retryMin = time.Second
	retryMax = time.Minute
)

// newPortAgentCmd is `hsulab connect ports-agent`, the per-user agent that keeps owner ports open. The agent definition
// starts it at every sign-in (portAgentSpec); nothing else calls it.
func newPortAgentCmd(f *cmdutil.Factory) *cobra.Command {
	var logFile string
	cmd := &cobra.Command{
		Use:    "ports-agent",
		Short:  "Keep owner ports open (run by the background agent)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			log := f.IOStreams.ErrOut
			if logFile != "" {
				agentunit.DetachConsole()
				// The same capped log as the other background agents (rotlog): a runaway agent cannot fill the disk.
				file, err := rotlog.Open(logFile, rotlog.Options{})
				if err != nil {
					return err
				}
				defer func() { _ = file.Close() }()
				log = file
			}
			return runPortAgent(cmd.Context(), f, log)
		},
	}
	cmd.Flags().StringVar(&logFile, "log-file", "", "write messages to this capped log file instead of stderr")
	return cmd
}

// runPortAgent keeps every owner port in connect-ports.json open until the agent is stopped.
func runPortAgent(ctx context.Context, f *cmdutil.Factory, log io.Writer) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	level, err := logging.ParseLevel(os.Getenv(logging.EnvLevel))
	if err != nil {
		level = logging.DefaultLevel
	}
	a := &portAgent{
		f: f, logger: logging.New(log, level),
		workers: map[string]context.CancelFunc{}, states: map[string]portAgentState{},
	}
	a.logger.Info("owner port agent started")
	a.run(ctx)
	a.logger.Info("owner port agent stopped")
	return nil
}

// portAgent holds the owner ports this process keeps open. Each port has one worker goroutine.
type portAgent struct {
	f      *cmdutil.Factory
	logger *slog.Logger

	mu      sync.Mutex
	workers map[string]context.CancelFunc // by portKey
	states  map[string]portAgentState     // by portKey: what the report says
	// written is the state last written to connect-ports-state.json, so an unchanged state is never written again.
	written []portAgentState
}

// portKey names an owner port: its machine and port.
func portKey(e portEntry) string { return e.MachineID + "/" + strconv.Itoa(e.Port) }

// run checks connect-ports.json every agentPoll and reads it only when its file identity, size or time changed. It
// starts a worker for each new port, stops the workers of removed ones, and writes the report when a state changed. On
// a clean stop it writes the report once more and returns.
func (a *portAgent) run(ctx context.Context) {
	ticker := time.NewTicker(agentPoll)
	defer ticker.Stop()
	var seen os.FileInfo
	loaded := false
	for {
		info, err := statPorts()
		if !loaded || err != nil || portFileChanged(seen, info) {
			loaded, seen = true, info
			list, lerr := loadPorts()
			if lerr != nil {
				a.logger.Warn("owner port list unreadable", "error", lerr.Error())
			} else {
				a.reconcile(ctx, list.Ports)
			}
		}
		a.flush(false)
		select {
		case <-ctx.Done():
			a.stopAll()
			a.flush(true)
			return
		case <-ticker.C:
		}
	}
}

// statPorts returns the file information of connect-ports.json, or nil when there is no such file.
func statPorts() (os.FileInfo, error) {
	path, err := configPath(portsFileName)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return info, err
}

// portFileChanged reports whether connect-ports.json may differ from the version described by prev. A rename-based
// write changes the file identity, an in-place write changes the modification time or size.
func portFileChanged(prev, cur os.FileInfo) bool {
	if prev == nil || cur == nil {
		return prev != cur
	}
	return !os.SameFile(prev, cur) || !prev.ModTime().Equal(cur.ModTime()) || prev.Size() != cur.Size()
}

// reconcile starts a worker for each listed port that has none, and stops the workers of ports no longer listed.
func (a *portAgent) reconcile(ctx context.Context, entries []portEntry) {
	want := map[string]portEntry{}
	for _, e := range entries {
		want[portKey(e)] = e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, cancel := range a.workers {
		if _, ok := want[key]; ok {
			continue
		}
		cancel()
		delete(a.workers, key)
		delete(a.states, key)
	}
	for key, e := range want {
		if _, ok := a.workers[key]; ok {
			continue
		}
		wctx, cancel := context.WithCancel(ctx)
		a.workers[key] = cancel
		a.states[key] = portAgentState{MachineID: e.MachineID, Machine: e.Machine, Port: e.Port, State: "waiting", Reason: "starting"}
		go a.keep(wctx, key, e)
	}
}

// stopAll cancels every worker.
func (a *portAgent) stopAll() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, cancel := range a.workers {
		cancel()
		delete(a.workers, key)
	}
}

// set records the state of one port. The report is written by flush.
func (a *portAgent) set(key string, s portAgentState) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.states[key]; !ok {
		return
	}
	a.states[key] = s
}

// flush writes the report only when a port's state changed since the last write, or when forced on a clean stop. An
// idle agent therefore never writes to disk.
func (a *portAgent) flush(force bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	current := make([]portAgentState, 0, len(a.states))
	for _, s := range a.states {
		current = append(current, s)
	}
	sortStates(current)
	if !force && sameStates(current, a.written) {
		return
	}
	if err := writeAgentReport(portAgentReport{Version: portsVersion, Ports: current}); err != nil {
		a.logger.Warn("owner port report not written", "error", err.Error())
		return
	}
	a.written = current
}

// keep holds one owner port open until ctx ends: it asks hsulabd for the machine's address, serves the port with this
// computer's device key, and waits with backoff when either fails.
func (a *portAgent) keep(ctx context.Context, key string, e portEntry) {
	backoff := retryMin
	for {
		if ctx.Err() != nil {
			return
		}
		connected := a.attempt(ctx, key, e)
		if ctx.Err() != nil {
			return
		}
		if connected {
			backoff = retryMin
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, retryMax)
	}
}

func (a *portAgent) attempt(ctx context.Context, key string, e portEntry) bool {
	info, err := hsulabAddress(ctx, e)
	if err != nil {
		a.setWaiting(key, e, "", "", reasonOf(err))
		return false
	}
	tunnel, err := portTunnel(a.f)
	if err != nil {
		a.setWaiting(key, e, info.Host, info.Address, reasonOf(err))
		return false
	}
	// The port is bound only once the relay session is up: a client that connects while the agent reconnects is refused
	// at once, not left waiting in a backlog.
	listen := func(ctx context.Context) (net.Listener, error) {
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", net.JoinHostPort(info.Address, strconv.Itoa(e.Port)))
		if err != nil {
			return nil, &clierr.Error{Exit: clierr.ExitError, Code: "local_port_in_use", Message: msg.T("local_port_in_use", info.Address+":"+strconv.Itoa(e.Port)), Err: err}
		}
		return ln, nil
	}
	connected := false
	ready := func() {
		connected = true
		a.set(key, portAgentState{MachineID: e.MachineID, Machine: info.Machine, Port: e.Port, Host: info.Host, Address: info.Address, State: "listening"})
		a.logger.Info("owner port listening", "machine", info.Machine, "port", e.Port)
	}
	refused := func(err error) {
		a.set(key, portAgentState{MachineID: e.MachineID, Machine: info.Machine, Port: e.Port, Host: info.Host, Address: info.Address, State: "refused", Reason: reasonOf(err)})
		a.logger.Warn("owner port connection refused by the machine", "machine", info.Machine, "port", e.Port, "reason", reasonOf(err))
	}
	err = tunnel.Serve(ctx, info.Machine, e.Port, listen, ready, refused)
	if ctx.Err() != nil {
		return connected
	}
	reason := reasonOf(err)
	a.setWaiting(key, e, info.Host, info.Address, reason)
	a.logger.Info("owner port waiting", "machine", info.Machine, "port", e.Port, "reason", reason)
	return connected
}

// setWaiting records that a port is not served now, and why.
func (a *portAgent) setWaiting(key string, e portEntry, host, address, reason string) {
	a.set(key, portAgentState{MachineID: e.MachineID, Machine: e.Machine, Port: e.Port, Host: host, Address: address, State: "waiting", Reason: reason})
}

func sortStates(s []portAgentState) {
	sort.Slice(s, func(i, j int) bool {
		if s[i].MachineID != s[j].MachineID {
			return s[i].MachineID < s[j].MachineID
		}
		return s[i].Port < s[j].Port
	})
}

// sameStates reports whether two reports carry the same port states.
func sameStates(a, b []portAgentState) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// writeAgentReport replaces connect-ports-state.json.
func writeAgentReport(report portAgentReport) error {
	path, err := configPath(portStateFileName)
	if err != nil {
		return err
	}
	return writeJSONFile(path, report)
}
