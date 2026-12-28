//go:build connect2

package machinecmd

import (
	"context"
	"os/user"
	"runtime"
	"slices"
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
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sysaccount"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

func registerPersonalAdd(cmd *cobra.Command, req *addRequest) {
	cmd.Flags().BoolVar(&req.noSSH, "no-ssh", false, "join with --personal without granting inbound SSH")
	cmd.Flags().BoolVar(&req.personal, "personal", false, "set up this personal computer and its SSH client, allowing your other personal machines to SSH as this OS user on Linux/macOS")
}

func guidedPersonal(ctx context.Context, f *cmdutil.Factory) (bool, string, error) {
	if runtime.GOOS == "windows" {
		return true, "", nil
	}
	allow, err := cmdutil.Ask(ctx, f.IOStreams, "Allow your other personal machines and web terminal to SSH here? / 允許自己的其他機器和網頁終端機使用 SSH 登入？", true)
	if err != nil || !allow {
		return true, "", err
	}
	login, err := personalLogin(ctx, f)
	return true, login, err
}

func personalLogin(ctx context.Context, f *cmdutil.Factory) (string, error) {
	if runtime.GOOS == "windows" {
		return "", nil
	}
	current := ""
	if u, err := user.Current(); err == nil {
		current = u.Username
	}
	logins, err := sysaccount.LoginAccounts("/")
	if err != nil {
		return "", clierr.UsageError("cannot verify local login accounts; check the account database or join with --no-ssh")
	}
	login, err := chooseLogin(ctx, f, current, logins)
	if err != nil || login == "" {
		return "", err
	}
	if p := sysaccount.Lookup(login); !p.Exists || p.System {
		return "", clierr.UsageError("choose an existing non-system SSH login")
	}
	cmdutil.Status(f.IOStreams, "SSH → %s (your personal machines and web terminal)", login)
	return login, nil
}

func chooseLogin(ctx context.Context, f *cmdutil.Factory, current string, logins []string) (string, error) {
	if slices.Contains(logins, current) {
		return current, nil
	}
	if !f.IOStreams.CanPrompt() {
		return "", clierr.UsageError("no matching local SSH account; run interactively or use --no-ssh")
	}
	choices := append([]string{"Skip incoming SSH / 不開放 SSH 登入"}, logins...)
	i, err := cmdutil.Select(ctx, f.IOStreams, "No matching local login. Choose your SSH account / 找不到對應帳號，請選擇本機登入帳號", choices, 0)
	if err != nil || i == 0 {
		return "", err
	}
	return choices[i], nil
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
	if _, err := personalAccess(ctx, api, id, accounts, ports, "", true, func(context.Context) (*deviceKey, error) { return key, nil }); err != nil {
		return err
	}
	if err := sshcmd.SetupClient(ctx, f); err != nil {
		return err
	}
	if login != "" {
		if sshcmd.CheckLocalSSHD(ctx) != nil {
			cmdutil.Status(f.IOStreams, "SSH permissions submitted for %s. No listener on 127.0.0.1:22. Check OpenSSH or Remote Login on this computer. No new signature is needed.", login)
		} else {
			cmdutil.Status(f.IOStreams, "SSH permissions submitted for %s. Local port 22 is listening. Remote login has not been tested.", login)
		}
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
	var replace string
	cmd := &cobra.Command{
		Use: "personal <machine>", Short: "Connect your personal machines using your authorized device",
		Long: `Preview access from all your other personal machines, including future ones.
An account enables SSH and HsuLab certificates and maps your HsuLab identity to that
existing local login. On an unshared personal machine this also enables the web terminal.
Use --replace-account OLD with --account NEW to remove an obsolete owner login.
Ports are private Mesh access. Existing grants stay in place,
including an existing all-ports grant. Use --apply to sign changes without a prompt.
With --account --apply, repair the SSH client on this enrolled computer too.
The target must be your personal machine. A submitted policy may still be pending on the daemon.`,
		Example: `  hsulab connect machine personal gpu1 --account alice --port TCP:8888
  hsulab connect machine personal gpu1 --account alice --port TCP:8888 --apply`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if replace != "" {
				if _, ok := policy.DefaultSSHAccount(replace); !ok || len(accounts) != 1 || accounts[0] == replace {
					return clierr.UsageError("--replace-account requires one different --account and an ordinary old login")
				}
			}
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
			result, err := personalAccess(ctx, api, id, accounts, requested, replace, apply, func(ctx context.Context) (*deviceKey, error) { return ensureSigner(ctx, f) })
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
	cmd.Flags().StringVar(&replace, "replace-account", "", "replace this previous owner login with --account, preserving other logins")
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

func personalAccess(ctx context.Context, api *connectapi.ClientWithResponses, id connectapi.Id, accounts []string, ports []docs.Range, replace string, apply bool, signer signerKey) (personalResult, error) {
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
	if m.Sshd != nil {
		for _, a := range accounts {
			for _, known := range m.Sshd.Accounts {
				if known.Username == a && (!known.Exists || known.System) {
					return out, clierr.UsageError("this machine reports a missing or system account; confirm the local login before signing")
				}
			}
			if m.Sshd.LoginAccounts != nil && !slices.Contains(*m.Sshd.LoginAccounts, a) {
				return out, clierr.UsageError("SSH login not reported by this machine; confirm the local account before signing")
			}
		}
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
	owner, changed, err := personalGrant(&next.Policy, accounts, ports, replace)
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
		out.PolicyChange, err = personalSSH(&draft, m, self, accounts, replace)
		if err != nil {
			return out, err
		}
		// The terminal grant is shared by all permitted people. Only change it for a sole owner.
		if len(draft.SSH.AccountMap) == 1 && len(draft.Signers) == 1 && len(draft.AdminsAllowed.SSHAccounts) == 0 && !slices.ContainsFunc(draft.Grants, func(g policy.Grant) bool { return slices.Contains(g.Permissions, "SSH") }) {
			var before []string
			for _, g := range next.Policy.Grants {
				if g.Grantee.Type == "web-terminal" {
					before = g.SSHAccounts
				}
			}
			after := ownerLogins(before, accounts, replace)
			if !slices.Equal(before, after) {
				if err := replaceIngress(&next.Policy, "web-terminal", []docs.Range{gatewayRange(22)}, after, time.Now()); err != nil {
					return out, err
				}
				out.MeshChange = true
			}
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
			_, err := personalSSH(doc, m, self, accounts, replace)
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

func personalSSH(doc *policy.MachinePolicy, m *connectapi.MachineDetail, self policy.SignerChain, accounts []string, replace string) (bool, error) {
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
	old := entry.Accounts
	entry.Accounts = ownerLogins(old, accounts, replace)
	return enable || !slices.Equal(entry.Accounts, old), doc.Validate()
}

func ownerLogins(before, accounts []string, replace string) []string {
	result := slices.Clone(before)
	if replace != "" {
		result = slices.DeleteFunc(result, func(a string) bool { return a == replace })
	}
	for _, a := range accounts {
		if !slices.Contains(result, a) {
			result = append(result, a)
		}
	}
	return result
}

func personalGrant(doc *docs.Policy, accounts []string, ports []docs.Range, replace string) (docs.Grant, bool, error) {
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
	old, oldPorts := owner.SSHAccounts, len(owner.Ports.Ranges)
	owner.SSHAccounts = ownerLogins(old, accounts, replace)
	for _, port := range ports {
		if !owner.Ports.All && !slices.ContainsFunc(owner.Ports.Ranges, func(r docs.Range) bool { return r.Proto == port.Proto && r.From <= port.From && r.To >= port.To }) {
			owner.Ports.Ranges = append(owner.Ports.Ranges, port)
		}
	}
	return *owner, doc.Version == 1 || !slices.Equal(old, owner.SSHAccounts) || oldPorts != len(owner.Ports.Ranges), nil
}
