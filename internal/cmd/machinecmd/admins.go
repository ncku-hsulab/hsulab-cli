package machinecmd

import (
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// newAdminsCmd is `hsulab connect machine admins`: what current Portal administrators may do on a lab machine
// (the signed policy's adminsAllowed). The list of administrators itself is Portal's and follows it live.
func newAdminsCmd(f *cmdutil.Factory) *cobra.Command {
	var (
		ssh    []string
		tunnel bool
		off    bool
		yes    bool
	)
	cmd := &cobra.Command{
		Use:   "admins <machine> [--ssh root] [--tunnel] | --off",
		Short: "Let Portal administrators log in to a lab machine",
		Long: `A lab machine belongs to the lab, not to the person who added it. This sets what every current
Portal administrator may do on it: log in over Connect SSH as the given local accounts (with an 1-hour
Portal certificate), and with --tunnel reach its published services. People who stop being
administrators lose it at once. It signs a new policy version with this computer's device key.

Without flags it shows the current setting.`,
		Example: `  hsulab connect machine admins pve --ssh root
  hsulab connect machine admins pve --off`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			changed := cmd.Flags().Changed
			change := changed("ssh") || changed("tunnel") || off
			if off && (changed("ssh") || changed("tunnel")) {
				return clierr.UsageError("%s", msg.T("admins_off_alone"))
			}
			accounts := cleanAccounts(ssh)
			if changed("ssh") && len(accounts) == 0 {
				return clierr.UsageError("%s", msg.T("admins_ssh_empty"))
			}
			ctx := cmd.Context()
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			id, err := resolveMachine(ctx, api, args[0])
			if err != nil {
				return err
			}
			m, err := getMachine(ctx, api, id)
			if err != nil {
				return err
			}
			if string(m.Kind) != "LAB" {
				return &clierr.Error{Exit: clierr.ExitConflict, Code: "not_lab_machine", Message: msg.T("admins_not_lab", m.Name), Hint: msg.T("hint_admins_not_lab")}
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			show := func(version uint64, allowed policy.AdminsAllowed) error {
				result := map[string]any{"machine": m.Name, "machineId": id.String(), "sshAccounts": allowed.SSHAccounts, "tunnel": allowed.Tunnel}
				if version > 0 {
					result["policyVersion"] = version
				}
				return printer.Print(result, func(t *output.Table) {
					t.Field(msg.T("label_name"), m.Name)
					t.Field(msg.T("label_admin_ssh"), accountsLabel(allowed.SSHAccounts))
					t.Field(msg.T("label_admin_tunnel"), yesNoLabel(allowed.Tunnel))
					if version > 0 {
						t.Field(msg.T("label_policy"), strconv.FormatUint(version, 10))
					}
				})
			}
			if !change {
				doc, err := policyDraft(ctx, api, id)
				if err != nil {
					return err
				}
				return show(0, doc.AdminsAllowed)
			}
			want := policy.AdminsAllowed{SSHAccounts: []string{}}
			if !off {
				want = policy.AdminsAllowed{SSHAccounts: accounts, Tunnel: tunnel}
				if !changed("ssh") {
					want.SSHAccounts = []string{}
				}
				question := msg.T("confirm_admins", m.Name, accountsLabel(want.SSHAccounts), yesNoLabel(want.Tunnel))
				if err := cmdutil.ConfirmCtx(ctx, f.IOStreams, yes, question); err != nil {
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
			version, err := editPolicy(ctx, api, key, id, func(doc *policy.MachinePolicy) error {
				doc.AdminsAllowed = want
				// Logging in as an account needs SSH and Portal certificates on; turning admins off leaves them as they are.
				if len(want.SSHAccounts) > 0 {
					doc.SSH.Enabled, doc.SSH.PortalCert = true, true
				}
				return nil
			})
			if err != nil {
				return err
			}
			return show(version, want)
		},
	}
	cmd.Flags().StringSliceVar(&ssh, "ssh", nil, "local accounts administrators may log in as (comma-separated), e.g. root")
	cmd.Flags().BoolVar(&tunnel, "tunnel", false, "also let administrators reach the machine's published services")
	cmd.Flags().BoolVar(&off, "off", false, "take administrator access away")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask before widening access")
	return cmd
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
