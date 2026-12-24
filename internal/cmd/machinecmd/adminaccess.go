package machinecmd

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// Administrator access on any machine (PROTOCOL.md 12.28). The owner (or a lab signer) decides, with a signed
// policy version, whether every current Portal administrator may log in over Connect SSH, as root, and reach the
// published services. Each subcommand changes one control, through the policy.SetAdmin* helpers every client uses.

// appliedWait is how long a change waits for the machine to say it applied the new version.
const appliedWait = 6 * time.Second

// adminView is the administrator access of one machine as Connect reports it.
type adminView struct {
	name, id       string
	online         bool
	access         policy.AdminAccess
	portalCert     bool
	rootLogin      string // allowed, refused or "" (not reported)
	version        int64
	appliedVersion int64
}

func newConnectAdminsCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "admins <machine>",
		Short: "Show or change what Portal administrators may do on a machine",
		Long: `What every current Portal administrator may do on a machine: log in over Connect SSH as the
accounts you allow, log in as root, and reach its published services. Each is off until you turn it
on, and each change signs a new policy version with this computer's device key. It has no expiry: it
lasts until you turn it off. Administrators log in with a fresh Passkey, and every login is in the
machine's activity log. The machine stays yours.

  hsulab connect machine admins gpu1                          show the four controls
  hsulab connect machine admins ssh gpu1 --accounts alice     administrators may log in as alice
  hsulab connect machine admins root gpu1 on                  also as root
  hsulab connect machine admins forward gpu1 on               and reach the published services
  hsulab connect machine admins ssh gpu1 --off                no administrator logins (root included)`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			v, err := readAdminView(ctx, api, args[0])
			if err != nil {
				return err
			}
			return printAdminView(f, v, false)
		},
	}
	cmd.AddCommand(newAdminSSHCmd(f), newAdminRootCmd(f), newAdminForwardCmd(f))
	return cmd
}

func newAdminSSHCmd(f *cmdutil.Factory) *cobra.Command {
	var (
		accounts []string
		off, yes bool
	)
	cmd := &cobra.Command{
		Use:   "ssh <machine> --accounts <a,b> | --off",
		Short: "Let Portal administrators log in over Connect SSH as the given accounts",
		Long: `Sets the local accounts every current Portal administrator may log in as. root is its own
switch (admins root). --off takes every administrator login away, root included. SSH and Portal
certificates are turned on in the same signed version when they are off.`,
		Example: `  hsulab connect machine admins ssh gpu1 --accounts alice,bob
  hsulab connect machine admins ssh gpu1 --off`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			list := cleanAccounts(accounts)
			switch {
			case off && cmd.Flags().Changed("accounts"):
				return clierr.UsageError("%s", msg.T("adm_off_alone"))
			case !off && len(list) == 0:
				return clierr.UsageError("%s", msg.T("adm_accounts_needed"))
			}
			for _, a := range list {
				if a == policy.RootAccount {
					return clierr.UsageError("%s", msg.T("adm_root_own_switch"))
				}
				if !policy.ValidAccount(a) {
					return clierr.UsageError("%s", msg.T("adm_account_invalid", a))
				}
			}
			return changeAdmin(cmd.Context(), f, args[0], yes, func(v adminView) (string, error) {
				if off {
					return "", nil
				}
				return msg.T("adm_confirm_ssh", v.name, strings.Join(list, ", ")) + "\n" + msg.T("adm_no_expiry"), nil
			}, adminSSHEdit(list, off))
		},
	}
	cmd.Flags().StringSliceVar(&accounts, "accounts", nil, "local accounts administrators may log in as (comma-separated; not root)")
	cmd.Flags().BoolVar(&off, "off", false, "take every administrator login away, root included")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask before widening access")
	return cmd
}

func newAdminRootCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "root <machine> on|off",
		Short: "Let Portal administrators log in as root",
		Long: `With root on, every current Portal administrator may log in as root over Connect SSH and can
operate the whole machine. It needs the machine's sshd to allow root logins (PermitRootLogin), as
hsulabd reports it; hsulabd never changes that setting. Off ends administrators' root sessions and
keeps their other accounts.`,
		Example: `  hsulab connect machine admins root gpu1 on
  hsulab connect machine admins root gpu1 off`,
		Args:      cobra.ExactArgs(2),
		ValidArgs: []string{"on", "off"},
		RunE: func(cmd *cobra.Command, args []string) error {
			on, err := onOff(args[1])
			if err != nil {
				return err
			}
			return changeAdmin(cmd.Context(), f, args[0], yes, func(v adminView) (string, error) {
				if !on {
					return "", nil
				}
				if err := rootReady(v); err != nil {
					return "", err
				}
				return msg.T("adm_confirm_root", v.name) + "\n" + msg.T("adm_no_expiry"), nil
			}, adminRootEdit(on))
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask before widening access")
	return cmd
}

func newAdminForwardCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "forward <machine> on|off",
		Short: "Let Portal administrators reach the machine's published services",
		Long: `With forward on, every current Portal administrator may reach the services the machine
publishes. It gives no SSH, and SSH gives no services.`,
		Example: `  hsulab connect machine admins forward gpu1 on
  hsulab connect machine admins forward gpu1 off`,
		Args:      cobra.ExactArgs(2),
		ValidArgs: []string{"on", "off"},
		RunE: func(cmd *cobra.Command, args []string) error {
			on, err := onOff(args[1])
			if err != nil {
				return err
			}
			return changeAdmin(cmd.Context(), f, args[0], yes, func(v adminView) (string, error) {
				if !on {
					return "", nil
				}
				return msg.T("adm_confirm_forward", v.name) + "\n" + msg.T("adm_no_expiry"), nil
			}, adminForwardEdit(on))
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask before widening access")
	return cmd
}

// adminSSHEdit sets the administrators' accounts other than root and turns SSH and Portal certificates on, which
// their logins need; off takes every administrator login away, root included, and leaves SSH as it is.
func adminSSHEdit(accounts []string, off bool) func(*policy.MachinePolicy) {
	return func(doc *policy.MachinePolicy) {
		if off {
			policy.SetAdminAccounts(doc, nil)
			policy.SetAdminRoot(doc, false)
			return
		}
		policy.SetAdminAccounts(doc, accounts)
		doc.SSH.Enabled, doc.SSH.PortalCert = true, true
	}
}

// adminRootEdit adds or removes root and keeps the other accounts; on also turns SSH and Portal certificates on.
func adminRootEdit(on bool) func(*policy.MachinePolicy) {
	return func(doc *policy.MachinePolicy) {
		policy.SetAdminRoot(doc, on)
		if on {
			doc.SSH.Enabled, doc.SSH.PortalCert = true, true
		}
	}
}

// adminForwardEdit turns the administrators' access to published services on or off.
func adminForwardEdit(on bool) func(*policy.MachinePolicy) {
	return func(doc *policy.MachinePolicy) { policy.SetAdminForward(doc, on) }
}

// rootReady refuses root unless the machine's own sshd report says root may log in. hsulabd never changes sshd.
func rootReady(v adminView) error {
	switch v.rootLogin {
	case "allowed":
		return nil
	case "refused":
		return &clierr.Error{Exit: clierr.ExitConflict, Code: "root_login_refused", Message: msg.T("adm_root_refused", v.name), Hint: msg.T("hint_root_refused")}
	}
	return &clierr.Error{Exit: clierr.ExitConflict, Code: "root_login_unknown", Message: msg.T("adm_root_unknown", v.name), Hint: msg.T("hint_root_unknown", v.name)}
}

func onOff(s string) (bool, error) {
	switch s {
	case "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, clierr.UsageError("%s", msg.T("adm_on_off"))
}

// changeAdmin reads the machine, asks (question returns "" for a change that only narrows access, or an error that
// stops it), signs the change as one policy version, then waits briefly for the machine to apply it and says
// whether it did. It never says applied before the machine does.
func changeAdmin(ctx context.Context, f *cmdutil.Factory, ref string, yes bool, question func(adminView) (string, error), edit func(*policy.MachinePolicy)) error {
	api, err := newConnect(f)
	if err != nil {
		return err
	}
	v, err := readAdminView(ctx, api, ref)
	if err != nil {
		return err
	}
	q, err := question(v)
	if err != nil {
		return err
	}
	if q != "" {
		if err := cmdutil.ConfirmCtx(ctx, f.IOStreams, yes, q); err != nil {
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
	id, err := parseID(v.id)
	if err != nil {
		return err
	}
	version, err := editPolicy(ctx, api, key, id, func(doc *policy.MachinePolicy) error {
		edit(doc)
		return nil
	})
	if err != nil {
		return err
	}
	if version > math.MaxInt64 {
		return printAdminView(f, v, true)
	}
	after := waitApplied(ctx, api, v.id, int64(version))
	return printAdminView(f, after, true)
}

// waitApplied rereads the machine until it reports version applied, it is offline, or appliedWait passes.
func waitApplied(ctx context.Context, api *connectapi.ClientWithResponses, id string, version int64) adminView {
	deadline := time.Now().Add(appliedWait)
	for {
		v, err := readAdminView(ctx, api, id)
		if err == nil && v.version < version {
			v.version = version
		}
		if err != nil || v.appliedVersion >= version || !v.online || time.Now().After(deadline) {
			if err != nil {
				return adminView{id: id, name: id, version: version}
			}
			return v
		}
		select {
		case <-ctx.Done():
			return v
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func readAdminView(ctx context.Context, api *connectapi.ClientWithResponses, ref string) (adminView, error) {
	id, err := resolveMachine(ctx, api, ref)
	if err != nil {
		return adminView{}, err
	}
	m, err := getMachine(ctx, api, id)
	if err != nil {
		return adminView{}, err
	}
	v := adminView{name: m.Name, id: id.String(), online: m.Online, version: int64(m.PolicyVersion), access: policy.AdminAccess{Accounts: []string{}}}
	if m.AppliedPolicyVersion != nil {
		v.appliedVersion = *m.AppliedPolicyVersion
	}
	if a := m.AdminAccess; a != nil {
		v.access = policy.AdminAccess{SSH: a.SshEnabled, Accounts: a.Accounts, Root: a.Root, Forward: a.Forward}
		if v.access.Accounts == nil {
			v.access.Accounts = []string{}
		}
		v.portalCert = a.PortalCert
		if a.RootLogin != nil {
			switch *a.RootLogin {
			case connectapi.MachineDetailAdminAccessRootLoginAllowed, connectapi.MachineDetailAdminAccessRootLoginRefused:
				v.rootLogin = string(*a.RootLogin)
			}
		}
	} else {
		return adminView{}, &clierr.Error{Exit: clierr.ExitForbidden, Code: "not_a_signer", Message: msg.T("adm_not_yours", m.Name)}
	}
	return v, nil
}

// state is the one word for where the latest version is: applied, sent (online, not yet confirmed) or offline.
func (v adminView) state() string {
	switch {
	case v.appliedVersion >= v.version:
		return "applied"
	case !v.online:
		return "offline"
	}
	return "sent"
}

func printAdminView(f *cmdutil.Factory, v adminView, changed bool) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	result := map[string]any{
		"machine": v.name, "machineId": v.id, "sshEnabled": v.access.SSH, "portalCert": v.portalCert,
		"accounts": v.access.Accounts, "root": v.access.Root, "forward": v.access.Forward,
		"rootLogin": nilIfEmpty(v.rootLogin), "expiresAt": nil,
		"policyVersion": v.version, "appliedPolicyVersion": v.appliedVersion, "state": v.state(),
	}
	return printer.Print(result, func(t *output.Table) {
		t.Field(msg.T("label_name"), v.name)
		t.Field(msg.T("adm_label_ssh"), yesNoLabel(v.access.SSH && v.portalCert))
		t.Field(msg.T("adm_label_accounts"), accountsLabel(v.access.Accounts))
		t.Field(msg.T("adm_label_root"), yesNoLabel(v.access.Root)+rootLoginNote(v.rootLogin))
		t.Field(msg.T("adm_label_forward"), yesNoLabel(v.access.Forward))
		t.Field(msg.T("adm_label_expiry"), msg.T("adm_no_expiry_short"))
		if changed || v.state() != "applied" {
			t.Field(msg.T("label_policy"), strconv.FormatInt(v.version, 10)+" · "+msg.T("adm_state_"+v.state()))
		}
	})
}

func rootLoginNote(rootLogin string) string {
	switch rootLogin {
	case "allowed":
		return ""
	case "refused":
		return " (" + msg.T("adm_sshd_refuses_root") + ")"
	}
	return " (" + msg.T("adm_sshd_root_unknown") + ")"
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// cleanAccounts trims, drops empty names and duplicates, keeping the order given.
func cleanAccounts(in []string) []string {
	out := []string{}
	for _, a := range in {
		a = strings.TrimSpace(a)
		if a != "" && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

func accountsLabel(accounts []string) string {
	if len(accounts) == 0 {
		return msg.T("admins_none")
	}
	return strings.Join(accounts, ", ")
}

func yesNoLabel(v bool) string {
	if v {
		return msg.T("yes_label")
	}
	return msg.T("no_label")
}
