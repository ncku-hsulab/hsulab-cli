package machinecmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/authcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/devicecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// A machine's services are part of its signed policy (machine-policy/1 `services`). Changing one
// means signing the next policy version with this computer's device key and uploading it, the same
// path the dashboard takes; hsulabd accepts it only when the key is on an approved signer's chain.

func newServiceCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "service",
		Aliases: []string{"services"},
		Short:   "List and change the services a machine publishes",
		Long: `A service is a port on the machine that HsuLab Connect may reach: people you grant access
mount it, and with --public-route an app route (hsulab service, hsulab app create --via connect)
may send public web traffic to it once the gateway may reach the port
(hsulab connect machine mesh <machine> --add-gateway-port <port> --sign; hsulab service does both).

Each change signs the machine's next policy version with this computer's device key, like the
dashboard does. It works on the machine itself and on any other computer you authorized; the
machine accepts it only from an approved device. <machine> may be left out on an enrolled
machine to mean this one.`,
		Example: `  hsulab connect machine service list gpu1
  hsulab connect machine service add gpu1 --name web --port 8000 --public-route
  hsulab connect machine service update gpu1 --name web --public-route=false
  hsulab connect machine service remove gpu1 --name web`,
	}
	cmd.AddCommand(newServiceListCmd(f), newServiceAddCmd(f), newServiceUpdateCmd(f), newServiceRemoveCmd(f))
	return cmd
}

func newServiceListCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "list [machine]",
		Short: "List a machine's services",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			id, err := machineArg(ctx, api, args)
			if err != nil {
				return err
			}
			m, err := getMachine(ctx, api, id)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(m.Services, func(t *output.Table) {
				t.Header(msg.T("col_name"), msg.T("col_protocol"), msg.T("col_port"), msg.T("col_public_route"), msg.T("col_routes"))
				for _, s := range m.Services {
					hosts := make([]string, 0, len(s.Routes))
					for _, r := range s.Routes {
						hosts = append(hosts, r.Host)
					}
					t.Row(s.Name, string(s.Protocol), strconv.Itoa(s.Port), yesNo(s.PublicRoute), strings.Join(hosts, ", "))
				}
			})
		},
	}
}

type serviceFlags struct {
	name        string
	port        int
	protocol    string
	publicRoute bool
}

func (s *serviceFlags) register(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.StringVar(&s.name, "name", "", "service name: lowercase letters, digits and hyphens, at most 40 characters")
	flags.IntVar(&s.port, "port", 0, "port on the machine")
	flags.StringVar(&s.protocol, "protocol", "http", "http, tcp or udp")
	flags.BoolVar(&s.publicRoute, "public-route", false, "let a public app route send web traffic to it (hsulab service, app create --via connect)")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.RegisterFlagCompletionFunc("protocol", cobra.FixedCompletions([]string{"http", "tcp", "udp"}, cobra.ShellCompDirectiveNoFileComp))
}

func parseServiceProtocol(value string) (string, error) {
	p := strings.ToUpper(strings.TrimSpace(value))
	if !slices.Contains([]string{"HTTP", "TCP", "UDP"}, p) {
		return "", clierr.UsageError("%s", msg.T("bad_service_protocol", value))
	}
	return p, nil
}

func checkService(s policy.Service) error {
	if !servicePattern(s.Name) {
		return clierr.UsageError("%s", msg.T("bad_service_name", s.Name))
	}
	if s.Port < 1 || s.Port > 65535 {
		return clierr.UsageError("%s", msg.T("bad_service_port"))
	}
	if s.PublicRoute && s.Protocol == "UDP" {
		return clierr.UsageError("%s", msg.T("udp_not_public"))
	}
	return nil
}

func servicePattern(name string) bool {
	if name == "" || len(name) > 40 || name[0] == '-' || name[len(name)-1] == '-' {
		return false
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

func newServiceAddCmd(f *cmdutil.Factory) *cobra.Command {
	var s serviceFlags
	cmd := &cobra.Command{
		Use:   "add [machine] --name <name> --port <port>",
		Short: "Publish a service on a machine",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			protocol, err := parseServiceProtocol(s.protocol)
			if err != nil {
				return err
			}
			svc := policy.Service{Name: s.name, Protocol: protocol, Port: s.port, PublicRoute: s.publicRoute}
			if err := checkService(svc); err != nil {
				return err
			}
			return runServiceChange(cmd, f, args, msg.T("service_added", svc.Name), func(services []policy.Service) ([]policy.Service, error) {
				for _, cur := range services {
					if cur.Name == svc.Name {
						return nil, &clierr.Error{Exit: clierr.ExitConflict, Code: "service_exists", Message: msg.T("service_exists", svc.Name), Hint: msg.T("hint_service_exists", svc.Name)}
					}
				}
				return append(services, svc), nil
			})
		},
	}
	s.register(cmd)
	_ = cmd.MarkFlagRequired("port")
	return cmd
}

func newServiceUpdateCmd(f *cmdutil.Factory) *cobra.Command {
	var (
		s   serviceFlags
		yes bool
	)
	cmd := &cobra.Command{
		Use:   "update [machine] --name <name> [--port] [--protocol] [--public-route]",
		Short: "Change a service's port, protocol or public-route setting",
		Long: `Changes only the flags you give. Turning --public-route off stops the app routes that use the
service; it asks first when there are any, unless --yes is given.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			changed := cmd.Flags().Changed
			if !changed("port") && !changed("protocol") && !changed("public-route") {
				return clierr.UsageError("%s", msg.T("service_nothing_to_change"))
			}
			var protocol string
			if changed("protocol") {
				p, err := parseServiceProtocol(s.protocol)
				if err != nil {
					return err
				}
				protocol = p
			}
			confirm := func(m *connectapi.MachineDetail) error {
				if !changed("public-route") || s.publicRoute {
					return nil
				}
				if hosts := routeHosts(m, s.name); len(hosts) > 0 {
					return cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_unpublish", s.name, strings.Join(hosts, ", ")))
				}
				return nil
			}
			return runServiceChangeConfirm(cmd, f, args, confirm, msg.T("service_updated", s.name), func(services []policy.Service) ([]policy.Service, error) {
				i := slices.IndexFunc(services, func(cur policy.Service) bool { return cur.Name == s.name })
				if i < 0 {
					return nil, noService(s.name)
				}
				next := services[i]
				if changed("port") {
					next.Port = s.port
				}
				if protocol != "" {
					next.Protocol = protocol
				}
				if changed("public-route") {
					next.PublicRoute = s.publicRoute
				}
				if err := checkService(next); err != nil {
					return nil, err
				}
				services[i] = next
				return services, nil
			})
		},
	}
	s.register(cmd)
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask before stopping app routes that use the service")
	return cmd
}

func newServiceRemoveCmd(f *cmdutil.Factory) *cobra.Command {
	var (
		name string
		yes  bool
	)
	cmd := &cobra.Command{
		Use:   "remove [machine] --name <name>",
		Short: "Stop publishing a service",
		Long: `Removes the service from the machine's policy. People's grants to it stop working and the
app routes that use it are deleted. Asks first unless --yes is given.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			confirm := func(m *connectapi.MachineDetail) error {
				question := msg.T("confirm_remove_service", name, m.Name)
				if hosts := routeHosts(m, name); len(hosts) > 0 {
					question = msg.T("confirm_remove_service_routes", name, m.Name, strings.Join(hosts, ", "))
				}
				return cmdutil.Confirm(f.IOStreams, yes, question)
			}
			return runServiceChangeConfirm(cmd, f, args, confirm, msg.T("service_removed", name), func(services []policy.Service) ([]policy.Service, error) {
				i := slices.IndexFunc(services, func(cur policy.Service) bool { return cur.Name == name })
				if i < 0 {
					return nil, noService(name)
				}
				return slices.Delete(services, i, i+1), nil
			})
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "service name")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	_ = cmd.MarkFlagRequired("name")
	return cmd
}

func noService(name string) error {
	return &clierr.Error{Exit: clierr.ExitNotFound, Code: "service_not_found", Message: msg.T("no_service", name), Hint: msg.T("hint_service_list")}
}

func routeHosts(m *connectapi.MachineDetail, service string) []string {
	var hosts []string
	for _, s := range m.Services {
		if s.Name == service {
			for _, r := range s.Routes {
				hosts = append(hosts, r.Host)
			}
		}
	}
	return hosts
}

func runServiceChange(cmd *cobra.Command, f *cmdutil.Factory, args []string, done string, edit serviceEdit) error {
	return runServiceChangeConfirm(cmd, f, args, nil, done, edit)
}

// runServiceChangeConfirm resolves the machine, asks confirm (when set) with the machine as Connect shows
// it, then signs and uploads the edited services.
func runServiceChangeConfirm(cmd *cobra.Command, f *cmdutil.Factory, args []string, confirm func(*connectapi.MachineDetail) error, done string, edit serviceEdit) error {
	ctx := cmd.Context()
	api, err := newConnect(f)
	if err != nil {
		return err
	}
	id, err := machineArg(ctx, api, args)
	if err != nil {
		return err
	}
	m, err := getMachine(ctx, api, id)
	if err != nil {
		return err
	}
	if confirm != nil {
		if err := confirm(m); err != nil {
			return err
		}
	}
	if err := ensureSigner(ctx, f); err != nil {
		return err
	}
	key, err := enrollmentKey(f)
	if err != nil {
		return err
	}
	version, services, err := editServices(ctx, api, key, id, edit)
	if err != nil {
		return err
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	result := map[string]any{"machine": m.Name, "machineId": id.String(), "policyVersion": version, "services": services}
	return printer.Print(result, func(t *output.Table) {
		t.Field(msg.T("label_result"), done)
		t.Field(msg.T("label_name"), m.Name)
		t.Field(msg.T("label_policy"), strconv.FormatUint(version, 10))
	})
}

// ensureSigner makes sure this computer's device key is on the person's chain, guiding through
// sign-in and authorizing this computer when it is not yet.
func ensureSigner(ctx context.Context, f *cmdutil.Factory) error {
	return devicecmd.EnsureChain(ctx, f, authcmd.DeviceSession(f), localDeviceLabel(), false)
}

// machineArg is the machine named in args, or this computer's enrolled machine when none is named.
func machineArg(ctx context.Context, api *connectapi.ClientWithResponses, args []string) (connectapi.Id, error) {
	if len(args) == 1 {
		return resolveMachine(ctx, api, args[0])
	}
	id, ok := LocalMachineID(ctx)
	if !ok {
		return connectapi.Id{}, clierr.UsageError("%s", msg.T("which_machine_service"))
	}
	return parseID(id)
}

// LocalMachineID is the machine ID of this computer's hsulabd, when it runs and is enrolled.
func LocalMachineID(ctx context.Context) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var st localapi.Status
	if err := localapi.NewClient(localapi.Endpoint).Get(ctx, "status", &st); err != nil {
		return "", false
	}
	if st.MachineID == "" || st.Removed {
		return "", false
	}
	return st.MachineID, true
}

func getMachine(ctx context.Context, api *connectapi.ClientWithResponses, id connectapi.Id) (*connectapi.MachineDetail, error) {
	resp, err := api.GetMachineWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, apiError(resp.StatusCode(), resp.Body)
	}
	return resp.JSON200, nil
}

// serviceEdit returns the next service list from the current one (which it may modify).
type serviceEdit func([]policy.Service) ([]policy.Service, error)

// editServices signs the machine's next policy version with services edited and uploads it. When another
// change lands first (409), it reads the new draft and tries once more.
func editServices(ctx context.Context, api *connectapi.ClientWithResponses, key *deviceKey, id connectapi.Id, edit serviceEdit) (uint64, []policy.Service, error) {
	var next []policy.Service
	version, err := editPolicy(ctx, api, key, id, func(doc *policy.MachinePolicy) error {
		current := slices.Clone(doc.Services)
		if current == nil {
			current = []policy.Service{}
		}
		edited, err := edit(current)
		if err != nil {
			return err
		}
		doc.Services, next = edited, edited
		return nil
	})
	return version, next, err
}

// policyEdit changes the next policy version in place.
type policyEdit func(*policy.MachinePolicy) error

// editPolicy signs the machine's next policy version as edit changes it and uploads it. When another change
// lands first (409), it reads the new draft and tries once more. It returns the version stored.
func editPolicy(ctx context.Context, api *connectapi.ClientWithResponses, key *deviceKey, id connectapi.Id, edit policyEdit) (uint64, error) {
	var lastErr error
	for range 2 {
		doc, err := policyDraft(ctx, api, id)
		if err != nil {
			return 0, err
		}
		if err := edit(&doc); err != nil {
			return 0, err
		}
		doc.IssuedAt = policy.NewTimestamp(time.Now())
		_, chains, err := chainProof(ctx, api)
		if err != nil {
			return 0, err
		}
		env, err := key.Sign(doc)
		if err != nil {
			return 0, err
		}
		env.Chains = chains
		canon, err := env.Canonical()
		if err != nil {
			return 0, err
		}
		resp, err := api.UploadMachinePolicyWithBodyWithResponse(ctx, id, "application/json", bytes.NewReader(canon))
		if err != nil {
			return 0, err
		}
		if resp.StatusCode() == http.StatusCreated {
			return doc.Version, nil
		}
		lastErr = apiError(resp.StatusCode(), resp.Body)
		if resp.StatusCode() != http.StatusConflict {
			break
		}
	}
	return 0, explainSignRefused(lastErr)
}

// explainSignRefused adds what to do when Connect refuses the signature.
func explainSignRefused(err error) error {
	e := clierr.AsError(err)
	if e.Exit == clierr.ExitForbidden || strings.Contains(e.Code, "signer") || strings.Contains(e.Code, "signature") {
		e.Hint = msg.T("hint_not_signer")
	}
	return e
}

// policyDraft is the machine's next policy document: the current one with the next version and
// previous hash filled in (GET /machines/{id}/policy/draft).
func policyDraft(ctx context.Context, api *connectapi.ClientWithResponses, id connectapi.Id) (policy.MachinePolicy, error) {
	draft, err := api.GetMachinePolicyDraftWithResponse(ctx, id, nil)
	if err != nil {
		return policy.MachinePolicy{}, err
	}
	if draft.StatusCode() != http.StatusOK {
		return policy.MachinePolicy{}, apiError(draft.StatusCode(), draft.Body)
	}
	var head struct {
		Version  uint64 `json:"version"`
		PrevHash string `json:"prevHash"`
		Payload  string `json:"payload"`
	}
	if err := json.Unmarshal(draft.Body, &head); err != nil {
		return policy.MachinePolicy{}, fmt.Errorf("read the policy draft: %w", err)
	}
	payload, err := policy.DecodeBase64URL(head.Payload)
	if err != nil {
		return policy.MachinePolicy{}, fmt.Errorf("read the policy draft: %w", err)
	}
	var doc policy.MachinePolicy
	if err := json.Unmarshal(payload, &doc); err != nil {
		return policy.MachinePolicy{}, fmt.Errorf("read the policy draft: %w", err)
	}
	doc.Version = head.Version
	doc.PrevHash = head.PrevHash
	return doc, nil
}

// PublicService is what PublishService changed, so it can be put back.
type PublicService struct {
	MachineID   string `json:"machineId"`
	MachineName string `json:"machineName"`
	Service     string `json:"service"`
	Port        int    `json:"port"`
	// Version is the policy version that made the service public (0 when it already was).
	Version uint64 `json:"version,omitempty"`
	// Created is true when the service was added for this exposure; false when an existing service was used.
	Created bool `json:"created"`
	// Opened is true when an existing service had publicRoute turned on for this exposure.
	Opened bool `json:"opened"`
	// GatewayAdded is true when this exposure added the port to the machine's Mesh policy.
	GatewayAdded bool `json:"gatewayAdded"`
}

// signerKey returns this computer's device key when a document is about to be signed.
type signerKey func(context.Context) (*deviceKey, error)

// publicHTTP reports whether the gateway may serve s now: an HTTP service open to public routes, with no
// pending reduction that closes it. The gateway serves no other protocol.
func publicHTTP(m *connectapi.MachineDetail, s connectapi.ServiceView) bool {
	if !s.PublicRoute || s.Protocol != connectapi.ServiceViewProtocolHTTP {
		return false
	}
	return m.Reductions == nil || !slices.ContainsFunc(*m.Reductions, func(r connectapi.Reduction) bool {
		return r.Target == s.Name && (r.Kind == connectapi.ReductionKindRemoveService || r.Kind == connectapi.ReductionKindUnpublishRoute)
	})
}

// ExposePrefix starts the names of services that hsulab service adds; such a service is removed again
// when no route uses it any more.
const ExposePrefix = "expose-"

// PublishService makes port on machineID reachable by a public app route. Two signed documents must allow
// it: the machine policy (a public HTTP service on the port, reused or added as expose-<port>) and the Mesh
// policy (the gateway may reach the port). It signs with this computer's device key only what is missing,
// and takes the service back when the Mesh policy cannot be signed.
func PublishService(ctx context.Context, f *cmdutil.Factory, machineID string, port int) (PublicService, error) {
	api, err := newConnect(f)
	if err != nil {
		return PublicService{}, err
	}
	id, err := parseID(machineID)
	if err != nil {
		return PublicService{}, err
	}
	return publishService(ctx, f, api, func(ctx context.Context) (*deviceKey, error) {
		if err := ensureSigner(ctx, f); err != nil {
			return nil, err
		}
		return enrollmentKey(f)
	}, id, port)
}

func publishService(ctx context.Context, f *cmdutil.Factory, api *connectapi.ClientWithResponses, signer signerKey, id connectapi.Id, port int) (PublicService, error) {
	out := PublicService{MachineID: id.String(), Port: port}
	m, err := getMachine(ctx, api, id)
	if err != nil {
		return out, err
	}
	out.MachineName = m.Name
	// Connect accepts the gateway port only once the service is public, but whether the person can and
	// wants to sign it is settled before anything changes.
	allowGateway, err := planGateway(ctx, f, api, signer, m, port)
	if err != nil {
		return out, err
	}
	i := slices.IndexFunc(m.Services, func(s connectapi.ServiceView) bool { return s.Port == port && publicHTTP(m, s) })
	if i >= 0 {
		out.Service, out.Created = m.Services[i].Name, strings.HasPrefix(m.Services[i].Name, ExposePrefix)
	} else if err := publishPort(ctx, api, signer, id, &out); err != nil {
		return out, err
	}
	if allowGateway == nil {
		return out, nil
	}
	if err := allowGateway(ctx); err != nil {
		if out.Version > 0 {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			if undo := out.undo(cleanup, f, api, signer, m); undo != nil {
				cmdutil.Status(f.IOStreams, "%s", msg.T("publish_undo_failed", out.Service, m.Name, clierr.AsError(undo).Error()))
			}
		}
		return out, err
	}
	out.GatewayAdded = true
	cmdutil.Status(f.IOStreams, "%s", msg.T("gateway_allowed", port, m.Name))
	return out, nil
}

// publishPort signs a public HTTP service on p.Port into the machine policy and records in p what changed.
func publishPort(ctx context.Context, api *connectapi.ClientWithResponses, signer signerKey, id connectapi.Id, p *PublicService) error {
	key, err := signer(ctx)
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%s%d", ExposePrefix, p.Port)
	p.Version, _, err = editServices(ctx, api, key, id, func(services []policy.Service) ([]policy.Service, error) {
		p.Service, p.Created, p.Opened = "", false, false
		for i, s := range services {
			if s.Port == p.Port && s.Protocol == "HTTP" {
				p.Service = s.Name
				p.Created = strings.HasPrefix(s.Name, ExposePrefix)
				p.Opened = !s.PublicRoute
				services[i].PublicRoute = true
				return services, nil
			}
		}
		if slices.ContainsFunc(services, func(s policy.Service) bool { return s.Name == name }) {
			return nil, &clierr.Error{Exit: clierr.ExitConflict, Code: "service_exists", Message: msg.T("service_exists", name), Hint: msg.T("hint_service_exists", name)}
		}
		p.Service, p.Created = name, true
		return append(services, policy.Service{Name: name, Protocol: "HTTP", Port: p.Port, PublicRoute: true}), nil
	})
	return err
}

// Unpublish undoes PublishService once the exposure's route is gone: it withdraws the gateway port, then
// removes a service expose added or turns publicRoute back off on one it opened. It changes nothing while a
// route other than ownHost still uses the service, and leaves a service that was already public before.
func (p PublicService) Unpublish(ctx context.Context, f *cmdutil.Factory, ownHost string) error {
	if !p.Created && !p.Opened && !p.GatewayAdded {
		return nil
	}
	api, err := newConnect(f)
	if err != nil {
		return err
	}
	id, err := parseID(p.MachineID)
	if err != nil {
		return err
	}
	return p.unpublish(ctx, f, api, func(context.Context) (*deviceKey, error) { return enrollmentKey(f) }, id, ownHost)
}

func (p PublicService) unpublish(ctx context.Context, f *cmdutil.Factory, api *connectapi.ClientWithResponses, signer signerKey, id connectapi.Id, ownHost string) error {
	m, err := getMachine(ctx, api, id)
	if err != nil {
		return err
	}
	// Connect may still list the exposure's own route for a moment after it was deleted.
	others := slices.DeleteFunc(routeHosts(m, p.Service), func(h string) bool { return strings.EqualFold(h, ownHost) })
	if len(others) > 0 {
		return nil
	}
	p.withdrawGateway(ctx, f, api, signer, m)
	if !p.Created && !p.Opened {
		return nil
	}
	return p.closeService(ctx, api, signer, id, p.Created)
}

// undo puts the service back as it was before a publish that failed halfway. Unlike unpublish it does not
// spare the service for other routes: they were not served before either.
func (p PublicService) undo(ctx context.Context, f *cmdutil.Factory, api *connectapi.ClientWithResponses, signer signerKey, m *connectapi.MachineDetail) error {
	p.withdrawGateway(ctx, f, api, signer, m) // the upload may have landed although its answer was lost
	return p.closeService(ctx, api, signer, m.Id, !p.Opened)
}

// withdrawGateway takes the gateway port back and says so. A failure is only reported, so the service is
// still closed: without a public service the port grants nothing.
func (p PublicService) withdrawGateway(ctx context.Context, f *cmdutil.Factory, api *connectapi.ClientWithResponses, signer signerKey, m *connectapi.MachineDetail) {
	if removed, err := withdrawGateway(ctx, api, signer, m, p.Service, p.Port); err != nil {
		cmdutil.Status(f.IOStreams, "%s", msg.T("gateway_withdraw_failed", p.Port, m.Name, clierr.AsError(err).Error()))
	} else if removed {
		cmdutil.Status(f.IOStreams, "%s", msg.T("gateway_withdrawn", p.Port, m.Name))
	}
}

// closeService signs the service out of the machine policy, or only turns its publicRoute off.
func (p PublicService) closeService(ctx context.Context, api *connectapi.ClientWithResponses, signer signerKey, id connectapi.Id, remove bool) error {
	key, err := signer(ctx)
	if err != nil {
		return err
	}
	_, _, err = editServices(ctx, api, key, id, func(services []policy.Service) ([]policy.Service, error) {
		i := slices.IndexFunc(services, func(s policy.Service) bool { return s.Name == p.Service && s.Port == p.Port })
		switch {
		case i < 0:
			return nil, errNothingToUndo
		case remove:
			return slices.Delete(services, i, i+1), nil
		default:
			services[i].PublicRoute = false
			return services, nil
		}
	})
	if errors.Is(err, errNothingToUndo) {
		return nil
	}
	return err
}

var errNothingToUndo = errors.New("the service is already gone")

// WaitLocalPolicy waits until this computer's hsulabd runs policy version v or later, so a route that
// needs the new version is not refused while the daemon catches up. It reports whether it got there.
func WaitLocalPolicy(ctx context.Context, v uint64, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		var st localapi.Status
		reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := localapi.NewClient(localapi.Endpoint).Get(reqCtx, "status", &st)
		cancel()
		if err == nil && st.PolicyVersion >= v {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
}
