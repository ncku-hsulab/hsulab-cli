// Package connectcmd implements `hsulab connect`: the local forwards of HsuLab Connect. Machines
// and services the person can reach are listed by Connect; hsulabd mounts them on loopback
// addresses under <service>.<machine>.hsulab.internal (design section 4.5).
//
// The CLI holds the user's token and reads Connect; the daemon has no user token. Commands that
// change mounts therefore first push the access snapshot to the daemon, then ask it to act.
package connectcmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/machinecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/sshcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/names"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// suffix is the DNS suffix of local forward names (design section 1, D9).
const suffix = "hsulab.internal"

// defaultPortMinutes and maxPortMinutes bound `connect port --for`.
const (
	defaultPortMinutes = 60
	maxPortMinutes     = 24 * 60
)

// NewCmd returns `hsulab connect`, the one entry for HsuLab Connect. The older forms (`connect list|on|off`,
// `hsulab machine ...`, `hsulab ssh status|setup`) stay and share the implementation with the grouped ones.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "connect",
		Short: "Reach HsuLab machines through local forwards (HsuLab Connect)",
		Long: `HsuLab Connect in one place: machines, the services they publish, SSH, and a read-only doctor.

Machines (the same as hsulab machine ...):
  hsulab connect machine list                     machines you own or that are shared with you, SSH-only ones too
  hsulab connect machine show gpu1
  hsulab connect machine add                      enroll this computer (PERSONAL by default)
  hsulab connect machine requests                 review access requests
  hsulab connect machine service list gpu1        what gpu1 publishes; add, update and remove sign its policy

Services you can use, mounted on this computer as <service>.<machine>.hsulab.internal (hsulabd must run):
  hsulab connect service list [gpu1]              published services you can use
  hsulab connect service mount jupyter.gpu1       mount one here (the same as connect on)
  hsulab connect service unmount jupyter.gpu1     stop mounting it here (the same as connect off)
  hsulab connect status                           what is mounted here and whether it listens

SSH and diagnosis:
  hsulab connect ssh status [gpu1]                what still stops an SSH login (the same as hsulab ssh status)
  hsulab connect ssh setup [gpu1]                 set up SSH on this computer (the same as hsulab ssh setup)
  hsulab connect doctor [gpu1]                    read-only: where the relay, the tunnel or sshd stops

More:
  hsulab connect port gpu1 5432                   owner: open any port of gpu1 here for a while
  hsulab connect sync                             manual refresh: ask hsulabd to re-read HsuLab Connect
  hsulab connect trust gpu1                       after you reinstalled gpu1: trust its new encryption key

The older forms keep working with the same flags, JSON and exit codes: connect list, connect on,
connect off, hsulab machine ... and hsulab ssh ....`,
	}
	cmd.AddCommand(newListCmd(f), newStatusCmd(f), newToggleCmd(f, true, ""), newToggleCmd(f, false, ""),
		newPortCmd(f), newSyncCmd(f), newTrustCmd(f), sshcmd.NewDoctorCmd(f),
		machinecmd.NewConnectCmd(f), newServiceCmd(f), sshcmd.NewConnectCmd(f))
	return cmd
}

// newServiceCmd returns `connect service`: the published services this person can use, and their mounts on this
// computer. It never changes what a machine publishes; that is `connect machine service`.
func newServiceCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "service",
		Short: "Published services you can use, and their mounts on this computer",
		Long: `Lists the services machines publish to you and mounts them on this computer. Mounting changes only
your mounts (on this computer and your mount preference in HsuLab Connect), never what the machine
publishes; that is hsulab connect machine service.`,
		Example: `  hsulab connect service list
  hsulab connect service list gpu1
  hsulab connect service mount jupyter.gpu1 --port 18888
  hsulab connect service unmount jupyter.gpu1`,
	}
	cmd.AddCommand(newServiceListCmd(f), newToggleCmd(f, true, "mount"), newToggleCmd(f, false, "unmount"))
	return cmd
}

// access is what this person can reach, read from Connect.
type access struct {
	machines []accessMachine
}

type accessMachine struct {
	id       string
	name     string
	owner    bool
	services []accessService
}

type accessService struct {
	name string
	port int
}

// connectClient returns an authenticated Connect client for the signed-in person.
func connectClient(f *cmdutil.Factory) (*connectapi.ClientWithResponses, error) {
	return connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal))
}

// readAccess lists the machines the caller owns or that are shared with them, and each machine's
// services. A shared machine is included only when the caller holds FORWARD on it.
func readAccess(ctx context.Context, f *cmdutil.Factory) (access, error) {
	api, err := connectClient(f)
	if err != nil {
		return access{}, err
	}
	scope := connectapi.Mine
	list, err := api.ListMachinesWithResponse(ctx, &connectapi.ListMachinesParams{Scope: &scope})
	if err != nil {
		return access{}, err
	}
	if list.JSON200 == nil {
		return access{}, apiError(list.StatusCode(), list.Body)
	}
	var out access
	for _, m := range list.JSON200.Items {
		detail, err := api.GetMachineWithResponse(ctx, m.Id)
		if err != nil {
			return access{}, err
		}
		if detail.JSON200 == nil {
			return access{}, apiError(detail.StatusCode(), detail.Body)
		}
		d := detail.JSON200
		if !d.Mine && !hasForward(d.Permissions) {
			continue
		}
		am := accessMachine{id: m.Id.String(), name: d.Name, owner: d.Mine}
		for _, s := range d.Services {
			am.services = append(am.services, accessService{name: s.Name, port: s.Port})
		}
		out.machines = append(out.machines, am)
	}
	return out, nil
}

func hasForward(perms []connectapi.MachineDetailPermissions) bool {
	for _, p := range perms {
		if string(p) == "FORWARD" {
			return true
		}
	}
	return false
}

// machineByName finds a machine the caller can reach.
func (a access) machineByName(name string) (accessMachine, bool) {
	for _, m := range a.machines {
		if m.name == name {
			return m, true
		}
	}
	return accessMachine{}, false
}

// daemon returns the local API client. A missing daemon is a clear, stable error.
func daemon() *localapi.Client {
	return newDaemon()
}

// newDaemon builds the local API client; tests point it at a fake hsulabd.
var newDaemon = func() *localapi.Client { return localapi.NewClient(localapi.Endpoint) }

// daemonInstallHint says how to start hsulabd on this platform.
func daemonInstallHint() string {
	if runtime.GOOS == "windows" {
		return msg.T("daemon_install_win")
	}
	return msg.T("daemon_install_unix")
}

// daemonError turns a local API failure into a CLI error with a stable code.
func daemonError(err error) error {
	var p *localapi.Problem
	if errors.As(err, &p) {
		return &clierr.Error{Exit: clierr.ExitError, Code: p.Code, Message: p.Message}
	}
	return &clierr.Error{
		Exit: clierr.ExitError, Code: "daemon_unavailable",
		Message: msg.T("daemon_not_running"), Hint: daemonInstallHint(),
		Err: err,
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func newSyncCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "sync",
		Short: "Refresh the mounts from HsuLab Connect now",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// The daemon asks the relay for the owner's AccessView (AccessViewRequest); the mounts follow
			// that view. Nothing is read from Connect here.
			if err := daemon().Post(cmd.Context(), "connect/sync", nil, nil); err != nil {
				return daemonError(err)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]bool{"requested": true}, func(t *output.Table) {
				t.Field("sync", "requested from HsuLab Connect")
			})
		},
	}
}

func newListCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List machines and services you can reach",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return listServices(cmd, f, "")
		},
	}
}

func newServiceListCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "list [machine]",
		Short: "List the published services you can use",
		Long: `Lists the services you can mount, from every machine or from one. The JSON is the same as
hsulab connect list. Machines you reach only with SSH publish nothing here; see hsulab connect machine
list and hsulab connect ssh status.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			machine := ""
			if len(args) == 1 {
				machine = args[0]
				if !names.ValidLabel(machine) {
					return clierr.UsageError("%s", msg.T("bad_machine_name"))
				}
			}
			return listServices(cmd, f, machine)
		},
	}
}

// listServices prints the services the person can mount, from every machine or only from machine. An empty list
// stays [] in JSON; on a terminal stderr says where SSH-only machines are.
func listServices(cmd *cobra.Command, f *cmdutil.Factory, machine string) error {
	a, err := readAccess(cmd.Context(), f)
	if err != nil {
		return err
	}
	type row struct {
		Name    string `json:"name"`
		Machine string `json:"machine"`
		Service string `json:"service,omitempty"`
		Port    int    `json:"port"`
		Owner   bool   `json:"owner"`
	}
	rows := []row{}
	for _, m := range a.machines {
		if machine != "" && m.name != machine {
			continue
		}
		for _, s := range m.services {
			rows = append(rows, row{Name: s.name + "." + m.name + "." + suffix, Machine: m.name, Service: s.name, Port: s.port, Owner: m.owner})
		}
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	if err := printer.Print(rows, func(t *output.Table) {
		t.Header("NAME", "PORT", "OWNER")
		for _, r := range rows {
			t.Row(r.Name, strconv.Itoa(r.Port), yesNo(r.Owner))
		}
	}); err != nil {
		return err
	}
	if len(rows) == 0 && f.IOStreams.IsStderrTTY() {
		fmt.Fprintln(f.IOStreams.ErrOut, msg.T("no_services_hint"))
	}
	return nil
}

func newStatusCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show what is mounted on this computer",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var st localapi.ConnectStatus
			if err := daemon().Get(cmd.Context(), "connect/status", &st); err != nil {
				return daemonError(err)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(st, func(t *output.Table) {
				t.Header("NAME", "PORT", "LOCAL PORT", "ADDRESS", "ENABLED", "LISTENING", "PROBLEM")
				for _, m := range st.Mounts {
					local := m.Port
					if m.LocalPort != 0 {
						local = m.LocalPort
					}
					t.Row(m.Name, strconv.Itoa(m.Port), strconv.Itoa(local), m.Address, yesNo(m.Enabled), yesNo(m.Listening), m.Problem)
				}
				t.Field("active streams", strconv.Itoa(st.ActiveStreams))
				for _, alert := range st.Alerts {
					t.Field("alert", alert)
				}
			})
		},
	}
}

// newTrustCmd builds `connect trust <machine>`: the person confirms a machine's changed Noise key, which hsulabd
// refused until now (a reinstall or reset, or someone impersonating the machine).
func newTrustCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "trust <machine>",
		Short: "Trust a machine's new encryption key after you reinstalled it",
		Long: `hsulabd stops connecting to a machine whose encryption key changed, because that can also mean
someone is impersonating it. Run this only when you reinstalled or reset that machine yourself.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			if !names.ValidLabel(name) {
				return clierr.UsageError("%s", msg.T("bad_machine_name"))
			}
			a, err := readAccess(cmd.Context(), f)
			if err != nil {
				return err
			}
			m, ok := a.machineByName(name)
			if !ok {
				return &clierr.Error{Exit: clierr.ExitNotFound, Code: "machine_not_found", Message: msg.T("machine_not_found", name)}
			}
			question := msg.T("trust_question", name)
			if err := cmdutil.Confirm(f.IOStreams, yes, question); err != nil {
				return err
			}
			if err := daemon().Post(cmd.Context(), "connect/trust", mustJSON(localapi.ConnectTrust{MachineID: m.id}), nil); err != nil {
				return daemonError(err)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]string{"name": name, "trusted": "true"}, func(t *output.Table) {
				t.Field("name", name)
				t.Field("trusted", "yes")
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

// newToggleCmd builds `connect on|off <service>.<machine>`, or with verb `connect service mount|unmount`: the
// same command under another name.
func newToggleCmd(f *cmdutil.Factory, enable bool, verb string) *cobra.Command {
	use, short := "off <service>.<machine>", "Stop mounting one service on this computer"
	if enable {
		use, short = "on <service>.<machine>", "Mount a service on this computer again"
	}
	switch verb {
	case "mount":
		use, short = "mount <service>.<machine>", "Mount a published service on this computer (the same as connect on)"
	case "unmount":
		use, short = "unmount <service>.<machine>", "Stop mounting a service on this computer (the same as connect off)"
	}
	var localPort int
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if localPort != 0 && !enable {
				return clierr.UsageError("%s", msg.T("port_on_only"))
			}
			if localPort < 0 || localPort > 65535 {
				return clierr.UsageError("%s", msg.T("port_range"))
			}
			svc, machineName, ok := strings.Cut(args[0], ".")
			if !ok || svc == "" || machineName == "" {
				return clierr.UsageError("%s", msg.T("service_form"))
			}
			// Names become hosts-file entries on this machine; only DNS labels are allowed.
			if !names.ValidLabel(svc) || !names.ValidLabel(machineName) {
				return clierr.UsageError("%s", msg.T("bad_service_names"))
			}
			a, err := readAccess(cmd.Context(), f)
			if err != nil {
				return err
			}
			m, ok := a.machineByName(machineName)
			if !ok {
				return &clierr.Error{Exit: clierr.ExitNotFound, Code: "machine_not_found", Message: msg.T("machine_not_found", machineName)}
			}
			note, err := toggleMount(cmd.Context(), f, m.id, svc, enable)
			if err != nil {
				return err
			}
			body := localapi.ConnectServiceToggle{MachineID: m.id, Service: svc, Enabled: enable, LocalPort: localPort}
			if err := daemon().Post(cmd.Context(), "connect/service", mustJSON(body), nil); err != nil {
				return daemonError(err)
			}
			if note != "" {
				fmt.Fprintln(cmd.ErrOrStderr(), note)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			state := "off"
			if enable {
				state = "on"
			}
			return printer.Print(map[string]string{"name": args[0], "state": state}, func(t *output.Table) {
				t.Field("name", args[0])
				t.Field("state", state)
			})
		},
	}
	if enable {
		cmd.Flags().IntVar(&localPort, "port", 0, "listen on this local port instead of the service's port (for example when a local program already uses it)")
	}
	return cmd
}

func newPortCmd(f *cmdutil.Factory) *cobra.Command {
	var (
		duration  time.Duration
		closing   bool
		localPort int
	)
	cmd := &cobra.Command{
		Use:   "port <machine> <port>",
		Short: "Owner: open any port of a machine for a while",
		Long: `Opens any port of one of your machines on this computer. With this computer's device key (after
hsulab auth login) the command opens its own tunnel and listens on 127.0.0.1:<port> (or --local-port)
until --for ends (default 1h, at most 24h) or you press Ctrl-C. The machine's policy must allow
any-port access for its owner.

A computer without a device key can use only declared services, through hsulabd.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			port, err := strconv.Atoi(args[1])
			if err != nil || port < 1 || port > 65535 {
				return clierr.UsageError("%s", msg.T("port_number"))
			}
			if !names.ValidLabel(args[0]) {
				return clierr.UsageError("%s", msg.T("bad_machine_name"))
			}
			if localPort == 0 {
				localPort = port
			}
			if localPort < 1 || localPort > 65535 {
				return clierr.UsageError("%s", msg.T("port_range"))
			}
			a, err := readAccess(cmd.Context(), f)
			if err != nil {
				return err
			}
			m, ok := a.machineByName(args[0])
			if !ok || !m.owner {
				return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_owner", Message: msg.T("any_port_owner_only")}
			}
			minutes := int(duration / time.Minute)
			if duration <= 0 {
				minutes = defaultPortMinutes
			}
			if minutes > maxPortMinutes {
				return clierr.UsageError("%s", msg.T("for_at_most_24h"))
			}
			if closing {
				body := localapi.ConnectPort{MachineID: m.id, Machine: m.name, Port: port, Close: true}
				if err := daemon().Post(cmd.Context(), "connect/port", mustJSON(body), nil); err != nil {
					return daemonError(err)
				}
				cmdutil.Status(f.IOStreams, "%s", msg.T("port_closed", m.name, port))
				return nil
			}
			if tunnel, err := sshcmd.NewPortTunnel(f); err == nil && tunnel.HasDevice() {
				return serveDirectPort(cmd.Context(), f, tunnel, m, port, localPort, time.Duration(minutes)*time.Minute)
			}
			// No device key: hsulabd's machine key reaches declared services only, so it refuses any port.
			body := localapi.ConnectPort{MachineID: m.id, Machine: m.name, Port: port, Minutes: minutes}
			if err := daemon().Post(cmd.Context(), "connect/port", mustJSON(body), nil); err != nil {
				var p *localapi.Problem
				if errors.As(err, &p) && p.Code == "machine_key_not_owner" {
					return &clierr.Error{Exit: clierr.ExitForbidden, Code: p.Code, Message: msg.T("no_device_declared_only"), Hint: msg.T("no_device_fix")}
				}
				return daemonError(err)
			}
			cmdutil.Status(f.IOStreams, "%s", msg.T("port_open_daemon", m.name+"."+suffix, port, minutes))
			return nil
		},
	}
	cmd.Flags().DurationVar(&duration, "for", 0, "how long the port stays open, for example 30m or 2h (default 1h)")
	cmd.Flags().BoolVar(&closing, "close", false, "close a port hsulabd opened earlier")
	cmd.Flags().IntVar(&localPort, "local-port", 0, "listen on this local port instead (default: the same port)")
	return cmd
}

// serveDirectPort listens on 127.0.0.1:localPort and carries each connection to port on m with this computer's
// device key, for at most d or until Ctrl-C.
func serveDirectPort(ctx context.Context, f *cmdutil.Factory, tunnel sshcmd.PortTunnel, m accessMachine, port, localPort int, d time.Duration) error {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort))
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return &clierr.Error{Exit: clierr.ExitError, Code: "local_port_in_use", Message: msg.T("local_port_in_use", addr), Err: err}
	}
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	printer, err := f.Printer()
	if err != nil {
		_ = ln.Close()
		return err
	}
	until := time.Now().Add(d)
	if err := printer.Print(map[string]any{"machine": m.name, "port": port, "listen": addr, "until": until.UTC().Format(time.RFC3339)}, func(t *output.Table) {
		t.Field("listen", addr)
		t.Field("to", fmt.Sprintf("%s:%d", m.name, port))
		t.Field("until", until.Local().Format("15:04")+" (Ctrl-C)")
	}); err != nil {
		_ = ln.Close()
		return err
	}
	var once sync.Once
	return tunnel.Serve(ctx, m.name, port, ln, func(err error) {
		once.Do(func() { cmdutil.Status(f.IOStreams, "%s", msg.T("port_refused", m.name, port)) })
	})
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// apiError turns a non-2xx Connect response into a CLI error with the server's stable code.
func apiError(status int, body []byte) error {
	var problem struct {
		Code   string `json:"code"`
		Detail string `json:"detail"`
		Title  string `json:"title"`
	}
	_ = json.Unmarshal(body, &problem)
	code := problem.Code
	if code == "" {
		code = fmt.Sprintf("http_%d", status)
	}
	text := problem.Detail
	if text == "" {
		text = problem.Title
	}
	if text == "" {
		text = http.StatusText(status)
	}
	exit := clierr.ExitError
	switch status {
	case http.StatusUnauthorized:
		exit = clierr.ExitAuth
	case http.StatusForbidden:
		exit = clierr.ExitForbidden
	case http.StatusNotFound:
		exit = clierr.ExitNotFound
	}
	return &clierr.Error{Exit: exit, Code: code, Message: text}
}
