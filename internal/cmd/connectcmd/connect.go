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
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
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

// NewCmd returns `hsulab connect`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "connect",
		Short: "Reach HsuLab machines through local forwards (HsuLab Connect)",
		Long: `Machines and services you can reach are mounted on this computer under names such as
jupyter.gpu1.hsulab.internal. hsulabd must be running. Each service keeps its loopback address,
so the same port works for every service.

  hsulab connect list                 what you can reach (from HsuLab Connect)
  hsulab connect status               what is mounted here and whether it listens
  hsulab connect off jupyter.gpu1     stop mounting one service on this computer
  hsulab connect on  jupyter.gpu1     mount it again
  hsulab connect port gpu1 5432       owner: open any port of gpu1 for a while
  hsulab connect sync                 manual refresh: ask hsulabd to re-read HsuLab Connect
  hsulab connect trust gpu1           after you reinstalled gpu1: trust its new encryption key`,
	}
	cmd.AddCommand(newListCmd(f), newStatusCmd(f), newToggleCmd(f, true), newToggleCmd(f, false),
		newPortCmd(f), newSyncCmd(f), newTrustCmd(f))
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
	return localapi.NewClient(localapi.Endpoint)
}

// daemonError turns a local API failure into a CLI error with a stable code.
func daemonError(err error) error {
	var p *localapi.Problem
	if errors.As(err, &p) {
		return &clierr.Error{Exit: clierr.ExitError, Code: p.Code, Message: p.Message}
	}
	return &clierr.Error{
		Exit: clierr.ExitError, Code: "daemon_unavailable",
		Message: "hsulabd is not running", Hint: "start it with `sudo hsulab daemon install`",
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
				for _, s := range m.services {
					rows = append(rows, row{Name: s.name + "." + m.name + "." + suffix, Machine: m.name, Service: s.name, Port: s.port, Owner: m.owner})
				}
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(rows, func(t *output.Table) {
				t.Header("NAME", "PORT", "OWNER")
				for _, r := range rows {
					t.Row(r.Name, strconv.Itoa(r.Port), yesNo(r.Owner))
				}
			})
		},
	}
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
				return clierr.UsageError("the machine name may use only letters, digits and hyphens")
			}
			a, err := readAccess(cmd.Context(), f)
			if err != nil {
				return err
			}
			m, ok := a.machineByName(name)
			if !ok {
				return &clierr.Error{Exit: clierr.ExitNotFound, Code: "machine_not_found", Message: fmt.Sprintf("no machine named %q is reachable", name)}
			}
			question := "信任 " + name + " 的新加密金鑰嗎？只有在你確認是你本人重新安裝或重設了這台機器時才應信任。"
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

// newToggleCmd builds `connect on|off <service>.<machine>`.
func newToggleCmd(f *cmdutil.Factory, enable bool) *cobra.Command {
	use, short := "off <service>.<machine>", "Stop mounting one service on this computer"
	if enable {
		use, short = "on <service>.<machine>", "Mount a service on this computer again"
	}
	var localPort int
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if localPort != 0 && !enable {
				return clierr.UsageError("--port applies to connect on only")
			}
			if localPort < 0 || localPort > 65535 {
				return clierr.UsageError("--port must be between 1 and 65535")
			}
			svc, machineName, ok := strings.Cut(args[0], ".")
			if !ok || svc == "" || machineName == "" {
				return clierr.UsageError("name the service as <service>.<machine>, for example jupyter.gpu1")
			}
			// Names become hosts-file entries on this machine; only DNS labels are allowed.
			if !names.ValidLabel(svc) || !names.ValidLabel(machineName) {
				return clierr.UsageError("the service and machine names may use only letters, digits and hyphens")
			}
			a, err := readAccess(cmd.Context(), f)
			if err != nil {
				return err
			}
			m, ok := a.machineByName(machineName)
			if !ok {
				return &clierr.Error{Exit: clierr.ExitNotFound, Code: "machine_not_found", Message: fmt.Sprintf("no machine named %q is reachable", machineName)}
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
		duration time.Duration
		closing  bool
	)
	cmd := &cobra.Command{
		Use:   "port <machine> <port>",
		Short: "Owner: open any port of a machine for a while",
		Long: `Opens a port of one of your machines on this computer, at <machine>.hsulab.internal:<port>.
It ends after --for (default 1h, at most 24h), when you run it with --close, or when hsulabd
restarts. The machine's policy must allow any-port access for its owner.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			port, err := strconv.Atoi(args[1])
			if err != nil || port < 1 || port > 65535 {
				return clierr.UsageError("port must be a number between 1 and 65535")
			}
			if !names.ValidLabel(args[0]) {
				return clierr.UsageError("the machine name may use only letters, digits and hyphens")
			}
			a, err := readAccess(cmd.Context(), f)
			if err != nil {
				return err
			}
			m, ok := a.machineByName(args[0])
			if !ok || !m.owner {
				return &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_owner", Message: "any-port access is for the owner of the machine"}
			}
			minutes := int(duration / time.Minute)
			if duration <= 0 {
				minutes = defaultPortMinutes
			}
			if minutes > maxPortMinutes {
				return clierr.UsageError("--for is at most 24h")
			}
			body := localapi.ConnectPort{MachineID: m.id, Machine: m.name, Port: port, Minutes: minutes, Close: closing}
			if err := daemon().Post(cmd.Context(), "connect/port", mustJSON(body), nil); err != nil {
				return daemonError(err)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			name := m.name + "." + suffix
			state := fmt.Sprintf("open for %d minutes", minutes)
			if closing {
				state = "closed"
			}
			return printer.Print(map[string]any{"name": name, "port": port, "state": state}, func(t *output.Table) {
				t.Field("name", fmt.Sprintf("%s:%d", name, port))
				t.Field("state", state)
			})
		},
	}
	cmd.Flags().DurationVar(&duration, "for", 0, "how long the port stays open, for example 30m or 2h (default 1h)")
	cmd.Flags().BoolVar(&closing, "close", false, "close the port now")
	return cmd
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
	msg := problem.Detail
	if msg == "" {
		msg = problem.Title
	}
	if msg == "" {
		msg = http.StatusText(status)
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
	return &clierr.Error{Exit: exit, Code: code, Message: msg}
}
