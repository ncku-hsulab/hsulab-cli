package connectcmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"

	"github.com/ncku-hsulab/hsulab-cli/internal/agentunit"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/sshcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/fsutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// An owner port is an any-port forward of one of the person's own machines, kept open by the per-user agent
// (ports_agent.go) with this computer's device key. Two files in the config directory hold it, each with one writer:
// connect-ports.json lists the ports the person asked for (written here only), and connect-ports-state.json is what the
// agent reports (written by the agent only).
const (
	portsFileName     = "connect-ports.json"
	portStateFileName = "connect-ports-state.json"
	portsVersion      = 1
)

// portEntry is one owner port this computer keeps open.
type portEntry struct {
	MachineID string    `json:"machineId"`
	Machine   string    `json:"machine"`
	Port      int       `json:"port"`
	AddedAt   time.Time `json:"addedAt"`
}

// portList is connect-ports.json.
type portList struct {
	Version int         `json:"version"`
	Ports   []portEntry `json:"ports"`
}

// portRow is one owner port as `hsulab connect port` and `hsulab connect status` print it. State is listening,
// waiting (Reason says why) or refused; a removed or already mounted port is printed with its own state.
type portRow struct {
	Machine string `json:"machine"`
	Port    int    `json:"port"`
	Host    string `json:"host"`
	Address string `json:"address,omitempty"`
	State   string `json:"state"`
	Reason  string `json:"reason,omitempty"`
}

// portAgentState is one owner port as the agent reports it.
type portAgentState struct {
	MachineID string `json:"machineId"`
	Machine   string `json:"machine"`
	Port      int    `json:"port"`
	Host      string `json:"host,omitempty"`
	Address   string `json:"address,omitempty"`
	State     string `json:"state"`
	Reason    string `json:"reason,omitempty"`
}

// portAgentReport is connect-ports-state.json. The agent writes it only when a port's state changes, and when it stops,
// so an idle agent writes nothing. Whether the agent runs is asked of the service manager (portAgentAlive), never read
// from this file.
type portAgentReport struct {
	Version int              `json:"version"`
	Ports   []portAgentState `json:"ports"`
}

// portTunnel returns the tunnel that serves owner ports with this computer's device key. Without a device key it fails
// with device_not_ready. Tests replace it.
var portTunnel = func(f *cmdutil.Factory) (sshcmd.PortTunnel, error) {
	tunnel, err := sshcmd.NewPortTunnel(f)
	if err != nil {
		return sshcmd.PortTunnel{}, errNoDevice(err)
	}
	if !tunnel.HasDevice() {
		return sshcmd.PortTunnel{}, errNoDevice(nil)
	}
	return tunnel, nil
}

// portAgentHost describes this computer's agent manager; tests replace it so nothing is loaded into launchd, systemd or
// the Task Scheduler.
var portAgentHost = agentunit.Current

// errNoDevice is the answer when this computer has no device key for owner ports.
func errNoDevice(cause error) error {
	return &clierr.Error{Exit: clierr.ExitForbidden, Code: "device_not_ready", Message: msg.T("no_device_port"), Hint: msg.T("no_device_fix"), Err: cause}
}

// portHost is the name a machine answers to on this computer, with the port.
func portHost(machine string, port int) string {
	return machine + "." + suffix + ":" + strconv.Itoa(port)
}

func configPath(name string) (string, error) {
	dir, err := config.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

// loadPorts reads the owner ports this computer should keep open. A missing file is an empty list.
func loadPorts() (portList, error) {
	path, err := configPath(portsFileName)
	if err != nil {
		return portList{}, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return portList{Version: portsVersion}, nil
	}
	if err != nil {
		return portList{}, err
	}
	var list portList
	if err := json.Unmarshal(data, &list); err != nil {
		return portList{}, fmt.Errorf("read %s: %w", path, err)
	}
	if list.Version != portsVersion {
		return portList{}, fmt.Errorf("%s has unsupported version %d", path, list.Version)
	}
	return list, nil
}

func savePorts(list portList) error {
	path, err := configPath(portsFileName)
	if err != nil {
		return err
	}
	list.Version = portsVersion
	return writeJSONFile(path, list)
}

// loadAgentReport reads what the agent last reported. A missing file is an empty report.
func loadAgentReport() (portAgentReport, error) {
	path, err := configPath(portStateFileName)
	if err != nil {
		return portAgentReport{}, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return portAgentReport{}, nil
	}
	if err != nil {
		return portAgentReport{}, err
	}
	var report portAgentReport
	if err := json.Unmarshal(data, &report); err != nil {
		return portAgentReport{}, fmt.Errorf("read %s: %w", path, err)
	}
	return report, nil
}

// writeJSONFile replaces path with v as JSON, through a temporary file beside it, readable by the person only.
func writeJSONFile(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return fsutil.Rename(name, path)
}

// hasMachine reports whether any owner port is kept on machineID.
func (l portList) hasMachine(machineID string) bool {
	for _, e := range l.Ports {
		if e.MachineID == machineID {
			return true
		}
	}
	return false
}

// index returns the position of the entry for machine and port, by machine name, or -1.
func (l portList) index(machine string, port int) int {
	for i, e := range l.Ports {
		if e.Machine == machine && e.Port == port {
			return i
		}
	}
	return -1
}

// portAgentSpec describes the per-user agent that keeps owner ports open: `hsulab connect ports-agent`.
func portAgentSpec() agentunit.Spec {
	return agentunit.Spec{
		Kind: "connect", Label: "ports",
		Description: "hsulab connect port: owner ports kept open for this user",
		Args:        []string{"connect", "ports-agent"},
	}
}

// portStatus returns the owner ports this computer keeps open, each with what the agent last reported. When the
// service manager says the agent is not running, every row says so, whatever the report file says.
func portStatus(ctx context.Context) ([]portRow, error) {
	list, err := loadPorts()
	if err != nil {
		return nil, err
	}
	report, err := loadAgentReport()
	if err != nil {
		return nil, err
	}
	alive := len(list.Ports) > 0 && portAgentAlive(ctx)
	rows := []portRow{}
	for _, e := range list.Ports {
		rows = append(rows, rowFor(e, report, alive))
	}
	return rows, nil
}

// portAgentAlive asks the service manager whether the owner port agent is running. It reads nothing from disk except the
// agent definition, and it is false when this platform has no agent.
func portAgentAlive(ctx context.Context) bool {
	host, err := portAgentHost()
	if err != nil {
		return false
	}
	return host.Alive(ctx, host.UnitFor(portAgentSpec()))
}

// rowFor is the row for one entry, from the agent's report.
func rowFor(e portEntry, report portAgentReport, fresh bool) portRow {
	row := portRow{Machine: e.Machine, Port: e.Port, Host: portHost(e.Machine, e.Port), State: "waiting", Reason: "starting"}
	for _, s := range report.Ports {
		if s.MachineID != e.MachineID || s.Port != e.Port {
			continue
		}
		if s.Host != "" {
			row.Host = s.Host + ":" + strconv.Itoa(e.Port)
		}
		row.Address = s.Address
		row.State, row.Reason = s.State, s.Reason
	}
	if !fresh {
		row.State, row.Reason = "waiting", "agent_not_running"
	}
	return row
}

// portStateText is the state of a row for people: "listening", or "waiting (starting)".
func portStateText(row portRow) string {
	if row.Reason == "" {
		return row.State
	}
	return row.State + " (" + row.Reason + ")"
}

func newPortCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "port <machine> <port>",
		Short: "Owner: keep a port of one of your machines open on this computer",
		Long: `Keeps one port of one of your machines open on this computer, as <machine>.hsulab.internal:<port>, for as long
as you keep it: a background agent serves it with this computer's device key, and it comes back after a restart.
Only the machine's owner can do this; a declared service is mounted with hsulab connect service mount instead.

Remove it with hsulab connect port rm <machine> <port>. hsulab connect status shows the state of each one.`,
		Example: `  hsulab connect port gpu1 5432
  hsulab connect port rm gpu1 5432`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			port, err := parsePort(args[1])
			if err != nil {
				return err
			}
			return addPort(cmd.Context(), f, args[0], port)
		},
	}
	cmd.AddCommand(newPortRemoveCmd(f))
	return cmd
}

func newPortRemoveCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "rm <machine> <port>",
		Short: "Stop keeping an owner port open on this computer",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			port, err := parsePort(args[1])
			if err != nil {
				return err
			}
			return removePort(cmd.Context(), f, args[0], port)
		},
	}
}

// parsePort reads a port number from the command line.
func parsePort(text string) (int, error) {
	port, err := strconv.Atoi(text)
	if err != nil || port < 1 || port > 65535 {
		return 0, clierr.UsageError("%s", msg.T("port_number"))
	}
	return port, nil
}

// addPort keeps machine's port open on this computer. A port a declared service of the machine is mounted on is
// reported and left alone. The agent is installed and started, and the port is persisted before it is served.
func addPort(ctx context.Context, f *cmdutil.Factory, machine string, port int) error {
	if !names.ValidLabel(machine) {
		return clierr.UsageError("%s", msg.T("bad_machine_name"))
	}
	a, err := readAccess(ctx, f)
	if err != nil {
		return err
	}
	m, ok := a.machineByName(machine)
	if !ok {
		return &clierr.Error{Exit: clierr.ExitNotFound, Code: "machine_not_found", Message: msg.T("machine_not_found", machine)}
	}
	if !m.owner {
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_owner", Message: msg.T("any_port_owner_only")}
	}
	if _, err := portTunnel(f); err != nil {
		return err
	}
	if svc, ok := m.serviceOnPort(port); ok {
		if mountedHere(ctx, m.id, svc.name) {
			return printPortRow(f, portRow{Machine: m.name, Port: port, Host: portHost(m.name, port), State: "mounted"}, msg.T("port_service_mounted", svc.name, m.name))
		}
		return &clierr.Error{Exit: clierr.ExitInvalid, Code: "port_is_service", Message: msg.T("port_is_service", port, svc.name, m.name, svc.name)}
	}

	list, err := loadPorts()
	if err != nil {
		return err
	}
	entry := portEntry{MachineID: m.id, Machine: m.name, Port: port, AddedAt: time.Now().UTC()}
	added := true
	if i := list.index(m.name, port); i >= 0 {
		added = false
		entry = list.Ports[i]
	} else {
		list.Ports = append(list.Ports, entry)
		if err := savePorts(list); err != nil {
			return err
		}
	}
	host, err := portAgentHost()
	if err == nil {
		_, err = host.Ensure(ctx, portAgentSpec())
	}
	if err != nil {
		if added {
			// Nothing keeps the port open: take it back, as `hsulab service` does for its route.
			list.Ports = list.Ports[:len(list.Ports)-1]
			_ = savePorts(list)
		}
		return &clierr.Error{Exit: clierr.ExitError, Code: "agent_install_failed", Message: msg.T("agent_install_failed", err), Err: err}
	}

	report, err := loadAgentReport()
	if err != nil {
		return err
	}
	row := rowFor(entry, report, portAgentAlive(ctx))
	if info, err := hsulabAddress(ctx, entry); err == nil {
		row.Address = info.Address
		row.Host = portHost(info.Machine, port)
	} else if row.Reason == "starting" {
		// hsulabd answers at once when it runs; without it the agent keeps retrying, and the reason says why.
		row.Reason = reasonOf(err)
	}
	return printPortRow(f, row, "")
}

// removePort stops keeping machine's port open. When no port is left, the agent is removed too.
func removePort(ctx context.Context, f *cmdutil.Factory, machine string, port int) error {
	if !names.ValidLabel(machine) {
		return clierr.UsageError("%s", msg.T("bad_machine_name"))
	}
	list, err := loadPorts()
	if err != nil {
		return err
	}
	i := list.index(machine, port)
	if i < 0 {
		return &clierr.Error{Exit: clierr.ExitNotFound, Code: "port_not_open", Message: msg.T("port_not_open", machine, port)}
	}
	removed := list.Ports[i]
	list.Ports = append(list.Ports[:i], list.Ports[i+1:]...)
	// The daemon is asked first: if it cannot release the machine's name, nothing changes and the command can be run
	// again. A machine the access view lists keeps its name, and the daemon says so.
	if !list.hasMachine(removed.MachineID) {
		if err := releaseMachineAddress(ctx, removed.MachineID); err != nil {
			return err
		}
	}
	if err := savePorts(list); err != nil {
		return err
	}
	if len(list.Ports) == 0 {
		host, err := portAgentHost()
		if err == nil {
			err = host.Uninstall(ctx, host.UnitFor(portAgentSpec()), false)
		}
		if err != nil {
			return &clierr.Error{Exit: clierr.ExitError, Code: "agent_stop_failed", Message: msg.T("agent_stop_failed", err), Err: err}
		}
	}
	return printPortRow(f, portRow{Machine: machine, Port: port, Host: portHost(machine, port), State: "removed"}, "")
}

// printPortRow prints one owner port; note, when set, is the message above it on a terminal.
func printPortRow(f *cmdutil.Factory, row portRow, note string) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	if note != "" {
		cmdutil.Status(f.IOStreams, "%s", note)
	}
	return printer.Print(row, func(t *output.Table) {
		t.Field("machine", row.Machine)
		t.Field("port", strconv.Itoa(row.Port))
		t.Field("host", row.Host)
		if row.Address != "" {
			t.Field("address", row.Address)
		}
		t.Field("state", portStateText(row))
	})
}

// serviceOnPort returns the declared service of the machine published on port, if any.
func (m accessMachine) serviceOnPort(port int) (accessService, bool) {
	for _, s := range m.services {
		if s.port == port {
			return s, true
		}
	}
	return accessService{}, false
}

// mountedHere reports whether hsulabd currently mounts the service of the machine on this computer. An unreachable
// hsulabd mounts nothing.
func mountedHere(ctx context.Context, machineID, service string) bool {
	var st localapi.ConnectStatus
	if err := daemon().Get(ctx, "connect/status", &st); err != nil {
		return false
	}
	for _, m := range st.Mounts {
		if m.MachineID == machineID && m.Service == service && m.Enabled {
			return true
		}
	}
	return false
}

// hsulabAddress asks hsulabd for the machine's loopback address; the name is added to the hosts file on the way.
func hsulabAddress(ctx context.Context, e portEntry) (localapi.ConnectMachineAddress, error) {
	var out localapi.ConnectMachineAddress
	body := localapi.ConnectMachineRef{MachineID: e.MachineID, Machine: e.Machine}
	if err := daemon().Post(ctx, "connect/address", mustJSON(body), &out); err != nil {
		return out, daemonError(err)
	}
	return out, nil
}

// releaseMachineAddress tells hsulabd the owner has no port left on a machine, so the name it gave the machine outside the
// access view is dropped. The machine's address stays allocated to it.
func releaseMachineAddress(ctx context.Context, machineID string) error {
	body := localapi.ConnectMachineRef{MachineID: machineID}
	if err := daemon().Post(ctx, "connect/address/release", mustJSON(body), nil); err != nil {
		return daemonError(err)
	}
	return nil
}

// reasonOf names why an owner port is waiting or refused, as a stable code the person can look up. A clierr keeps its
// own code. A refused handshake means the machine refused the connection; a failed handshake means the two ends could
// not agree on keys; anything else is a connection failure.
func reasonOf(err error) string {
	if err == nil {
		return ""
	}
	var ce *clierr.Error
	if errors.As(err, &ce) && ce.Code != "" && ce.Code != "error" {
		return ce.Code
	}
	switch {
	case errors.Is(err, noise.ErrRefused):
		return "machine_refused"
	case errors.Is(err, noise.ErrHandshake):
		return "handshake_failed"
	}
	return "connect_failed"
}
