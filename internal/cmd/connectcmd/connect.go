// Package connectcmd implements `hsulab connect`: the local forwards of HsuLab Connect. Machines
// and services the person can reach are listed by Connect; hsulabd gives each machine one loopback
// address named <machine>.hsulab.internal and mounts its declared services on that address. Owner ports
// (`hsulab connect port`) are kept open by a per-user agent (ports.go, ports_agent.go; mesh spec section 13a).
//
// The CLI holds the user's token and reads Connect; the daemon has no user token. Commands that
// change mounts therefore first push the access snapshot to the daemon, then ask it to act.
package connectcmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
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

// NewCmd returns `hsulab connect`, the one entry for HsuLab Connect: machines, services, SSH and the doctor.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "connect",
		Short: "Reach HsuLab machines through local forwards (HsuLab Connect)",
		Long: `HsuLab Connect in one place: machines, the services they publish, SSH, and a read-only doctor.

Machines:
  hsulab connect machine list                     machines you own or that are shared with you, SSH-only ones too
  hsulab connect machine show gpu1
  hsulab connect machine add                      enroll this computer (PERSONAL by default)
  hsulab connect machine requests                 review access requests
  hsulab connect machine service list gpu1        what gpu1 publishes; add, update and remove sign its policy

Services you can use: each machine is <machine>.hsulab.internal on this computer, and its services listen on it
(hsulabd must run):
  hsulab connect service list [gpu1]              published services you can use
  hsulab connect service mount jupyter.gpu1       mount one here: gpu1.hsulab.internal:8888
  hsulab connect service unmount jupyter.gpu1     stop mounting it here
  hsulab connect status                           what is mounted and kept open here, and whether it listens

SSH and diagnosis:
  hsulab connect ssh status [gpu1]                what still stops an SSH login
  hsulab connect ssh setup [gpu1]                 set up SSH on this computer
  hsulab connect doctor [gpu1]                    read-only: where the relay, the tunnel or sshd stops

Owner ports (your own machines, any port, kept open until you remove it):
  hsulab connect port gpu1 5432                   keep gpu1.hsulab.internal:5432 open on this computer
  hsulab connect port rm gpu1 5432                stop keeping it open
  hsulab connect sync                             manual refresh: ask hsulabd to re-read HsuLab Connect
  hsulab connect trust gpu1                       after you reinstalled gpu1: trust its new encryption key`,
	}
	cmd.AddCommand(newStatusCmd(f), newPortCmd(f), newSyncCmd(f), newTrustCmd(f), sshcmd.NewDoctorCmd(f),
		machinecmd.NewConnectCmd(f), newServiceCmd(f), sshcmd.NewConnectCmd(f), newPortAgentCmd(f))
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
  hsulab connect service mount jupyter.gpu1
  hsulab connect service unmount jupyter.gpu1
  hsulab connect service forward jupyter.gpu1 --as-admin`,
	}
	cmd.AddCommand(newServiceListCmd(f), newToggleCmd(f, true), newToggleCmd(f, false), newServiceForwardCmd(f))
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

func newServiceListCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "list [machine]",
		Short: "List the published services you can use",
		Long: `Lists the services you can mount, from every machine or from one. Machines you reach only with SSH
publish nothing here; see hsulab connect machine list and hsulab connect ssh status.`,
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

// newStatusCmd is `hsulab connect status`: the declared services mounted here, and the owner ports kept open here.
func newStatusCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show what is mounted and kept open on this computer",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var st localapi.ConnectStatus
			if err := daemon().Get(cmd.Context(), "connect/status", &st); err != nil {
				return daemonError(err)
			}
			ports, err := portStatus(time.Now())
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			report := statusReport{ConnectStatus: st, Ports: ports}
			return printer.Print(report, func(t *output.Table) {
				t.Header("SERVICE", "HOST", "PORT", "ADDRESS", "ENABLED", "LISTENING", "PROBLEM")
				for _, m := range st.Mounts {
					t.Row(m.Service, m.Host, strconv.Itoa(m.Port), m.Address, yesNo(m.Enabled), yesNo(m.Listening), m.Problem)
				}
				for _, p := range ports {
					t.Field("port", p.Host+":"+strconv.Itoa(p.Port)+"  "+portStateText(p))
				}
				t.Field("active streams", strconv.Itoa(st.ActiveStreams))
				for _, alert := range st.Alerts {
					t.Field("alert", alert)
				}
			})
		},
	}
}

// statusReport is the JSON form of `hsulab connect status`: the daemon's mounts, then the owner ports.
type statusReport struct {
	localapi.ConnectStatus
	Ports []portRow `json:"ports"`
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

// newToggleCmd builds `connect service mount|unmount <service>.<machine>`.
func newToggleCmd(f *cmdutil.Factory, enable bool) *cobra.Command {
	use, short := "unmount <service>.<machine>", "Stop mounting a service on this computer"
	if enable {
		use, short = "mount <service>.<machine>", "Mount a published service on this computer"
	}
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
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
			body := localapi.ConnectServiceToggle{MachineID: m.id, Service: svc, Enabled: enable}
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
			state := "unmounted"
			if enable {
				state = "mounted"
			}
			return printer.Print(map[string]string{"name": args[0], "state": state}, func(t *output.Table) {
				t.Field("name", args[0])
				t.Field("state", state)
			})
		},
	}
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
