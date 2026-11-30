package machinecmd

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/spf13/cobra"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// accountRow is one local account hsulabd created on a shared machine, with its home directory size
// for the removal preview (GET /machines/{id}/accounts).
type accountRow struct {
	Username  string `json:"username"`
	HomeBytes int64  `json:"homeBytes"`
}

func newAccountsCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "accounts",
		Short: "Local accounts hsulabd created on a shared machine",
		Long: `Lists the accounts hsulabd created on a shared machine, and removes one with a signed
removal: the command shows the home directory size, asks to confirm, signs hsulab.account-removal/1
with this computer's device key and sends it to HsuLab Connect. hsulabd deletes only accounts its
ledger records.`,
	}
	cmd.AddCommand(newAccountsListCmd(f), newAccountsRemoveCmd(f))
	return cmd
}

func machineRef(f *cmdutil.Factory, ref string) (connectapi.Id, error) {
	api, err := newConnect(f)
	if err != nil {
		return connectapi.Id{}, err
	}
	return resolveMachine(context.Background(), api, ref)
}

// listAccounts reads the accounts of one machine.
func listAccounts(ctx context.Context, f *cmdutil.Factory, id connectapi.Id) ([]accountRow, error) {
	api, err := newConnect(f)
	if err != nil {
		return nil, err
	}
	resp, err := api.ListMachineAccountsWithResponse(ctx, id)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, apiError(resp.StatusCode(), resp.Body)
	}
	rows := make([]accountRow, 0, len(resp.JSON200.Items))
	for _, it := range resp.JSON200.Items {
		row := accountRow{Username: it.Username}
		if it.HomeBytes != nil {
			row.HomeBytes = int64(*it.HomeBytes)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func newAccountsListCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "list <machine>",
		Short: "List the local accounts hsulabd created on a machine",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := machineRef(f, args[0])
			if err != nil {
				return err
			}
			rows, err := listAccounts(cmd.Context(), f, id)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(rows, func(t *output.Table) {
				t.Header("ACCOUNT", "HOME SIZE")
				for _, r := range rows {
					t.Row(r.Username, fmt.Sprintf("%d bytes", r.HomeBytes))
				}
			})
		},
	}
}

func newAccountsRemoveCmd(f *cmdutil.Factory) *cobra.Command {
	var keepHome, yes bool
	cmd := &cobra.Command{
		Use:   "remove <machine> <account>",
		Short: "Remove a local account with a signed removal",
		Long: `Removes a local account that hsulabd created, and its home directory unless --keep-home is
given. Undo is not possible: the account and its files are deleted on the machine.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			id, err := machineRef(f, args[0])
			if err != nil {
				return err
			}
			rows, err := listAccounts(ctx, f, id)
			if err != nil {
				return err
			}
			var row *accountRow
			for i := range rows {
				if rows[i].Username == args[1] {
					row = &rows[i]
				}
			}
			if row == nil {
				return &clierr.Error{Exit: clierr.ExitNotFound, Code: "account_not_recorded", Message: fmt.Sprintf("hsulabd did not create account %q on %s", args[1], args[0])}
			}
			what := "delete the account and its home directory (" + fmt.Sprintf("%d bytes", row.HomeBytes) + ")"
			if keepHome {
				what = "delete the account and keep its home directory"
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, fmt.Sprintf("Remove %s on %s: %s? This cannot be undone.", args[1], args[0], what)); err != nil {
				return err
			}
			key, err := enrollmentKey(f)
			if err != nil {
				return err
			}
			doc := policy.AccountRemoval{
				Type: policy.TypeAccountRemoval, RemovalID: uuid.NewString(), MachineID: id.String(),
				Accounts: []policy.AccountRemoved{{Username: args[1], RemoveHome: !keepHome}},
				IssuedAt: policy.NewTimestamp(time.Now().UTC()),
			}
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			env, err := key.Sign(doc)
			if err != nil {
				return err
			}
			// The signer must chain to the machine's signers (PROTOCOL.md 4.1), so the chain proof travels with
			// the document, as it does for policy uploads.
			_, chains, err := chainProof(ctx, api, key)
			if err != nil {
				return err
			}
			env.Chains = chains
			canonical, err := env.Canonical()
			if err != nil {
				return err
			}
			// The body is the signed envelope itself (postAccountRemoval). Connect answers 202 with the removalId.
			resp, err := api.PostAccountRemovalWithBodyWithResponse(ctx, id, "application/json", bytes.NewReader(canonical))
			if err != nil {
				return err
			}
			if resp.JSON202 == nil {
				return apiError(resp.StatusCode(), resp.Body)
			}
			result := map[string]string{
				"machine": args[0], "account": args[1],
				"removalId": resp.JSON202.RemovalId.String(), "status": string(resp.JSON202.Status),
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(result, func(t *output.Table) {
				t.Field("removal", "sent to HsuLab Connect for "+args[0]+" ("+args[1]+"), "+string(resp.JSON202.Status))
				t.Field("removalId", resp.JSON202.RemovalId.String())
			})
		},
	}
	cmd.Flags().BoolVar(&keepHome, "keep-home", false, "delete the account but keep its home directory")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "confirm without asking")
	return cmd
}
