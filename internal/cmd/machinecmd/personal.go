//go:build connect2

package machinecmd

import (
	"context"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/sshcmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

func registerPersonalAdd(cmd *cobra.Command, req *addRequest) {
	cmd.Flags().BoolVar(&req.personal, "personal", false, "set up this personal computer and its SSH client, allowing your other personal machines to SSH as this OS user on Linux/macOS")
}

func personalLogin() (string, error) {
	if runtime.GOOS == "windows" {
		return "", nil
	}
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	uid, err := strconv.Atoi(u.Uid)
	if _, ok := policy.DefaultSSHAccount(u.Username); err != nil || !ok || uid < 500 || (runtime.GOOS == "linux" && uid < 1000) {
		return "", clierr.UsageError("run personal enrollment as your regular local user")
	}
	return u.Username, nil
}

func finishPersonal(ctx context.Context, f *cmdutil.Factory, api *connectapi.ClientWithResponses, key *deviceKey, machine, login string) error {
	id, err := parseID(machine)
	if err != nil {
		return err
	}
	var accounts []string
	var ports []docs.Range
	if login != "" {
		accounts = []string{login}
		ports = []docs.Range{gatewayRange(22)}
	}
	if _, err := personalAccess(ctx, api, id, accounts, ports, true, func(context.Context) (*deviceKey, error) { return key, nil }); err != nil {
		return err
	}
	if err := sshcmd.SetupClient(ctx, f); err != nil {
		return err
	}
	if login != "" {
		cmdutil.Status(f.IOStreams, "Personal SSH configured for %s. The destination needs a running OpenSSH server.", login)
	} else {
		cmdutil.Status(f.IOStreams, "Personal Mesh and outbound SSH configured.")
	}
	return nil
}

type personalResult struct {
	Machine      string     `json:"machine"`
	Owner        string     `json:"owner"`
	Accounts     []string   `json:"ownerSSHAccounts"`
	Ports        docs.Ports `json:"ownerPorts"`
	PolicyChange bool       `json:"policyChange"`
	MeshChange   bool       `json:"meshChange"`
	Status       string     `json:"status"`
}

func newPersonalCmd(f *cmdutil.Factory) *cobra.Command {
	var accounts, ports []string
	var apply bool
	cmd := &cobra.Command{
		Use: "personal <machine>", Short: "Connect your personal machines using your authorized device",
		Long: `Preview access from all your other personal machines, including future ones.
An account enables SSH and HsuLab certificates and maps your HsuLab identity to that
existing local login. Ports are private Mesh access. Existing grants stay in place,
including an existing all-ports grant. Use --apply to sign changes without a prompt.
With --account --apply, repair the SSH client on this enrolled computer too.
The target must be your personal machine. A submitted policy may still be pending on the daemon.`,
		Example: `  hsulab connect machine personal gpu1 --account alice --port TCP:8888
  hsulab connect machine personal gpu1 --account alice --port TCP:8888 --apply`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			requested, err := personalPorts(accounts, ports)
			if err != nil {
				return err
			}
			p, err := f.Printer()
			if err != nil {
				return err
			}
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			id, err := resolveMachine(ctx, api, args[0])
			if err != nil {
				return err
			}
			result, err := personalAccess(ctx, api, id, accounts, requested, apply, func(ctx context.Context) (*deviceKey, error) { return ensureSigner(ctx, f) })
			if err != nil {
				return err
			}
			if apply && len(accounts) > 0 {
				if _, ok := LocalMachineID(ctx); ok {
					if err := sshcmd.SetupClient(ctx, f); err != nil {
						return &clierr.Error{Exit: clierr.ExitError, Code: "personal_client_setup_failed", Message: "Personal policy " + result.Status + ". Local SSH setup failed: " + err.Error(), Hint: "Run hsulab connect ssh setup to repair the client.", Err: err}
					}
				} else {
					cmdutil.Status(f.IOStreams, "Local SSH setup skipped. Check hsulab daemon status under the installation owner.")
				}
			}
			return p.Print(result, func(t *output.Table) {
				t.Field(result.Machine, result.Status)
				t.Field("Owner SSH", accountsLabel(result.Accounts))
				t.Field("Owner Mesh", meshAccess(docs.Grant{Ports: result.Ports}))
			})
		},
	}
	cmd.Flags().StringSliceVar(&accounts, "account", nil, "add an existing local SSH login for the owner (repeatable)")
	cmd.Flags().StringArrayVar(&ports, "port", nil, "add one private service port, e.g. TCP:8888 or UDP:5000 (repeatable)")
	cmd.Flags().BoolVar(&apply, "apply", false, "sign and submit the owner changes with this authorized device")
	return cmd
}

func personalPorts(accounts, values []string) ([]docs.Range, error) {
	if len(accounts)+len(values) == 0 {
		return nil, clierr.UsageError("specify --account or --port")
	}
	for _, account := range accounts {
		if _, ok := policy.DefaultSSHAccount(account); !ok {
			return nil, clierr.UsageError("choose a non-system local SSH account")
		}
	}
	var ports []docs.Range
	if len(accounts) > 0 {
		ports = append(ports, gatewayRange(22))
	}
	for _, v := range values {
		p, err := groupPorts([]string{v})
		if err != nil || p.All || strings.Contains(v, "-") || p.Ranges[0] == gatewayRange(22) {
			return nil, clierr.UsageError("specify a single TCP or UDP port; use --account for SSH")
		}
		ports = append(ports, p.Ranges[0])
	}
	return ports, nil
}

func personalAccess(ctx context.Context, api *connectapi.ClientWithResponses, id connectapi.Id, accounts []string, ports []docs.Range, apply bool, signer signerKey) (personalResult, error) {
	var out personalResult
	m, err := getMachine(ctx, api, id)
	if err != nil {
		return out, err
	}
	if m.Id != id || !m.Mine || (m.CanSign != nil && !*m.CanSign) || m.Kind != "PERSONAL" || m.OwnerUserId == nil || deref(m.Disabled) || m.PendingAuthorityChange != nil || len(deref(m.Reductions)) > 0 {
		return out, personalReview()
	}
	self, _, err := chainProof(ctx, api)
	if err != nil {
		return out, err
	}
	if self.UserID != m.OwnerUserId.String() || self.RootKeyID == "" {
		return out, personalReview()
	}
	if len(accounts) > 0 && strings.Contains(strings.ToLower(deref(m.Os)), "windows") {
		return out, clierr.UsageError("this Windows destination does not support Portal SSH certificates")
	}
	next, err := readMeshDraft(ctx, api, m, false)
	if err != nil {
		return out, err
	}
	if next.closed || next.Version == 1 && !joinsWithDefaults(next.Policy) {
		return out, reviewNeeded(m)
	}
	owner, changed, err := personalGrant(&next.Policy, accounts, ports)
	if err != nil {
		return out, err
	}
	out = personalResult{Machine: m.Name, Owner: self.UserID, Accounts: owner.SSHAccounts, Ports: owner.Ports, MeshChange: changed, Status: "preview"}
	var draft policy.MachinePolicy
	if len(accounts) > 0 {
		draft, err = policyDraft(ctx, api, id)
		if err != nil {
			return out, err
		}
		out.PolicyChange, err = personalSSH(&draft, m, self, accounts)
		if err != nil {
			return out, err
		}
	}
	if !out.PolicyChange && !out.MeshChange {
		out.Status = "unchanged"
		return out, nil
	}
	if !apply {
		return out, nil
	}
	key, err := signer(ctx)
	if err != nil {
		return out, err
	}
	if out.PolicyChange {
		_, err = editPolicy(ctx, api, key, id, func(doc *policy.MachinePolicy) error {
			if doc.Version != draft.Version || doc.PrevHash != draft.PrevHash {
				return personalReview()
			}
			_, err := personalSSH(doc, m, self, accounts)
			return err
		})
		if err != nil {
			return out, err
		}
	}
	if out.MeshChange {
		if _, err = uploadMesh(ctx, api, key, id, next.Policy); err != nil {
			if out.PolicyChange {
				failure := *clierr.AsError(err)
				failure.Message = "SSH policy submitted, Mesh update failed. Check both policies before retrying. " + failure.Message
				return out, &failure
			}
			return out, err
		}
	}
	out.Status = "submitted"
	return out, nil
}

func personalReview() error {
	return &clierr.Error{Exit: clierr.ExitForbidden, Code: "personal_review_required", Message: "Review the machine owner, signing chain and access restrictions in Portal before changing personal access."}
}

func personalSSH(doc *policy.MachinePolicy, m *connectapi.MachineDetail, self policy.SignerChain, accounts []string) (bool, error) {
	if doc.Type != policy.TypeMachinePolicy || doc.Kind != "PERSONAL" || doc.OwnerUserID != self.UserID || doc.MachineID != m.Id.String() || doc.MachineKeyID != deref(m.MachineKeyId) || doc.AuthorityChange != nil || !slices.Contains(doc.Signers, self) || m.PolicyVersion < 1 || doc.Version != uint64(m.PolicyVersion)+1 || doc.Validate() != nil {
		return false, personalReview()
	}
	ssh := &doc.SSH
	enable := !ssh.Enabled || !ssh.PortalCert
	// Switching SSH back on must not activate dormant logins for other people.
	if ssh.SharedServer.Enabled || (enable && (len(doc.AdminsAllowed.SSHAccounts) > 0 || len(doc.Signers) != 1 || slices.ContainsFunc(doc.Grants, func(g policy.Grant) bool { return slices.Contains(g.Permissions, "SSH") }))) {
		return false, personalReview()
	}
	who := policy.Grantee{Type: "user", ID: self.UserID, ChainRootKeyID: self.RootKeyID}
	var entry *policy.AccountMap
	for i := range ssh.AccountMap {
		row := &ssh.AccountMap[i]
		if row.Grantee != who {
			if enable || row.Grantee.ID == self.UserID {
				return false, personalReview()
			}
			continue
		}
		if entry != nil || enable && slices.Contains(row.Accounts, "root") {
			return false, personalReview()
		}
		entry = row
	}
	if entry == nil {
		ssh.AccountMap = append(ssh.AccountMap, policy.AccountMap{Grantee: who})
		entry = &ssh.AccountMap[len(ssh.AccountMap)-1]
	}
	ssh.Enabled, ssh.PortalCert = true, true
	old := len(entry.Accounts)
	for _, a := range accounts {
		if !slices.Contains(entry.Accounts, a) {
			entry.Accounts = append(entry.Accounts, a)
		}
	}
	return enable || len(entry.Accounts) != old, doc.Validate()
}

func personalGrant(doc *docs.Policy, accounts []string, ports []docs.Range) (docs.Grant, bool, error) {
	var owner *docs.Grant
	for i := range doc.Grants {
		g := &doc.Grants[i]
		if g.Grantee.Type != "owner-machines" {
			continue
		}
		if owner != nil || g.DeviceKey != "" || g.Grantee.ID != "" || g.Grantee.ChainRootKeyID != "" || g.IdleExpiry != 0 || g.ExpiresAt != nil {
			return docs.Grant{}, false, personalReview()
		}
		owner = g
	}
	if owner == nil {
		doc.Grants = append(doc.Grants, docs.DefaultGrant(uuid.NewString(), docs.Grantee{Type: "owner-machines"}, docs.Ports{}, time.Now()))
		owner = &doc.Grants[len(doc.Grants)-1]
		owner.Ports = docs.Ports{}
	}
	if doc.Version == 1 {
		owner.Ports = docs.Ports{Ranges: []docs.Range{}}
	}
	old := len(owner.SSHAccounts) + len(owner.Ports.Ranges)
	for _, a := range accounts {
		if !slices.Contains(owner.SSHAccounts, a) {
			owner.SSHAccounts = append(owner.SSHAccounts, a)
		}
	}
	for _, port := range ports {
		if !owner.Ports.All && !slices.ContainsFunc(owner.Ports.Ranges, func(r docs.Range) bool { return r.Proto == port.Proto && r.From <= port.From && r.To >= port.To }) {
			owner.Ports.Ranges = append(owner.Ports.Ranges, port)
		}
	}
	return *owner, doc.Version == 1 || old != len(owner.SSHAccounts)+len(owner.Ports.Ranges), nil
}
