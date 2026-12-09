package machinecmd

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// NewCmd returns `hsulab machine`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "machine",
		Short: "Enroll and manage machines running hsulabd (HsuLab Connect)",
		Long: `A machine is a computer or server enrolled with HsuLab Connect. Its hsulabd daemon
holds the machine key; Connect stores only the public key and the signed policy.

Add this computer with ` + "`hsulab machine add`" + ` (it asks for sudo when needed), or enroll a remote
machine over SSH with ` + "`hsulab machine add --ssh user@host`" + `. The name is derived when --name is omitted.`,
	}
	cmd.AddCommand(newAddCmd(f), newListCmd(f), newShowCmd(f), newRemoveCmd(f), newRenameCmd(), newJoinTokenCmd(f), newAccountsCmd(f), newResetLockCmd(f), newRequestsCmd(f), newServiceCmd(f), newAdminsCmd(f), newHandoverCmd(f))
	return cmd
}

// NewConnectCmd returns `hsulab connect machine`: the machine commands under the unified `hsulab connect`
// entry. Each subcommand is built by the same constructor as under `hsulab machine`, so flags, JSON and exit
// codes are the same; `hsulab machine` stays as it is. Commands that change what a remote machine publishes
// (`service add|update|remove`) sign its policy exactly as `hsulab machine service` does.
func NewConnectCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "machine",
		Short: "Machines: list, show, add, access requests and the services they publish",
		Long: `The machine commands of HsuLab Connect, the same as ` + "`hsulab machine`" + `:

  hsulab connect machine list                    machines you own or that are shared with you, SSH-only ones too
  hsulab connect machine show gpu1
  hsulab connect machine add                     enroll this computer (PERSONAL unless --kind LAB)
  hsulab connect machine requests                review access requests
  hsulab connect machine service list gpu1       what gpu1 publishes (change it with add, update, remove)

` + "`connect machine service`" + ` changes what the remote machine publishes and signs its policy. Mounting a published
service on this computer is ` + "`hsulab connect service mount`" + `.`,
	}
	cmd.AddCommand(newListCmd(f), newShowCmd(f), newAddCmd(f), newRequestsCmd(f), newServiceCmd(f))
	return cmd
}

func newListCmd(f *cmdutil.Factory) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List machines you own or that are shared with you",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			scope := connectapi.Mine
			if all {
				scope = connectapi.All
			}
			resp, err := api.ListMachinesWithResponse(cmd.Context(), &connectapi.ListMachinesParams{Scope: &scope})
			if err != nil {
				return err
			}
			if resp.JSON200 == nil {
				return apiError(resp.StatusCode(), resp.Body)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			items := resp.JSON200.Items
			return printer.Print(items, func(t *output.Table) {
				t.Header(msg.T("col_name"), msg.T("col_kind"), msg.T("col_online"), "OS", msg.T("col_version"), msg.T("col_policy"))
				for _, m := range items {
					t.Row(m.Name, string(m.Kind), yesNo(m.Online), deref(m.Os), deref(m.DaemonVersion), strconv.Itoa(m.PolicyVersion))
				}
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "administrators: every machine, read-only")
	return cmd
}

func newShowCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "show <machine>",
		Short: "Show a machine's hardware, services and grants",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			id, err := resolveMachine(cmd.Context(), api, args[0])
			if err != nil {
				return err
			}
			resp, err := api.GetMachineWithResponse(cmd.Context(), id)
			if err != nil {
				return err
			}
			if resp.JSON200 == nil {
				return apiError(resp.StatusCode(), resp.Body)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			m := resp.JSON200
			return printer.Print(m, func(t *output.Table) {
				t.Field(msg.T("label_name"), m.Name)
				t.Field(msg.T("label_kind"), string(m.Kind))
				t.Field(msg.T("label_online"), yesNo(m.Online))
				t.Field(msg.T("label_version"), deref(m.DaemonVersion))
				t.Field(msg.T("label_policy"), strconv.Itoa(m.PolicyVersion))
				t.Field(msg.T("label_services"), strconv.Itoa(len(m.Services)))
				t.Field(msg.T("label_grants"), strconv.Itoa(len(m.Grants)))
			})
		},
	}
}

func newRemoveCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "remove <machine>",
		Short: "Remove a machine and revoke everything it granted",
		Long: `Shows what the removal affects (routes, grants, local accounts the daemon created) and asks
you to type the machine name. Local accounts and home directories are listed but never deleted
by this command; hsulabd removes them only through a signed instruction.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			id, err := resolveMachine(ctx, api, args[0])
			if err != nil {
				return err
			}
			preview, err := api.GetMachineDeletionPreviewWithResponse(ctx, id)
			if err != nil {
				return err
			}
			if preview.JSON200 == nil {
				return apiError(preview.StatusCode(), preview.Body)
			}
			fmt.Fprintln(f.IOStreams.ErrOut, msg.T("remove_impact", args[0], len(preview.JSON200.Grants), len(preview.JSON200.Routes), len(preview.JSON200.LocalAccounts)))
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_remove", args[0])); err != nil {
				return err
			}
			body, err := json.Marshal(connectapi.DeleteMachineRequest{ConfirmName: args[0]})
			if err != nil {
				return err
			}
			resp, err := api.DeleteMachineWithBodyWithResponse(ctx, id, "application/json", bytesReader(body))
			if err != nil {
				return err
			}
			if resp.JSON200 == nil {
				return apiError(resp.StatusCode(), resp.Body)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"removed": true, "machine": args[0]}, func(t *output.Table) { t.Field(msg.T("label_result"), msg.T("removed", args[0])) })
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func newRenameCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "rename <machine> <new-name>",
		Short: "Rename a machine (not available yet)",
		Args:  cobra.ExactArgs(2),
		RunE: func(*cobra.Command, []string) error {
			return &clierr.Error{
				Exit:    clierr.ExitError,
				Code:    "rename_unavailable",
				Message: msg.T("rename_unavailable"),
				Hint:    msg.T("hint_rename_unavailable"),
			}
		},
	}
}

func newJoinTokenCmd(f *cmdutil.Factory) *cobra.Command {
	var count int
	var expires time.Duration
	cmd := &cobra.Command{
		Use:   "join-token",
		Short: "Create a join token for bulk lab enrollment (signed by your device key)",
		Long: `Creates a lab join token: the secret is shown once, and only its hash is sent to Connect,
inside a document signed by your CLI device key. Portal cannot create join tokens. Machines
that join with a token start with no grants.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if count < 1 || count > 1000 {
				return clierr.UsageError("%s", msg.T("bad_count"))
			}
			if expires <= 0 || expires > 7*24*time.Hour {
				return clierr.UsageError("%s", msg.T("bad_expires"))
			}
			key, err := enrollmentKey(f)
			if err != nil {
				return err
			}
			api, err := newConnect(f)
			if err != nil {
				return err
			}
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				return err
			}
			now := time.Now().UTC()
			doc := policy.JoinToken{
				Type:      "hsulab.join-token/1",
				TokenID:   uuid.NewString(),
				IssuedBy:  key.KeyID(),
				Kind:      "LAB",
				MaxUses:   count,
				IssuedAt:  policy.NewTimestamp(now),
				ExpiresAt: policy.NewTimestamp(now.Add(expires)),
				TokenHash: policy.TokenHashOf(secret),
			}
			env, err := key.Sign(doc)
			if err != nil {
				return err
			}
			envJSON, err := env.Canonical()
			if err != nil {
				return err
			}
			body, err := json.Marshal(map[string]any{"document": json.RawMessage(envJSON)})
			if err != nil {
				return err
			}
			resp, err := api.CreateJoinTokenWithBodyWithResponse(cmd.Context(), "application/json", bytesReader(body))
			if err != nil {
				return err
			}
			if resp.JSON201 == nil {
				return apiError(resp.StatusCode(), resp.Body)
			}
			token := base64.RawURLEncoding.EncodeToString(secret)
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"token": token, "maxUses": count, "expiresAt": doc.ExpiresAt, "id": resp.JSON201.Id},
				func(t *output.Table) {
					t.Field(msg.T("label_token"), msg.T("shown_once", token))
					t.Field(msg.T("label_uses"), msg.T("up_to", count))
				})
		},
	}
	cmd.Flags().IntVar(&count, "count", 1, "how many machines may join with this token (1-1000)")
	cmd.Flags().DurationVar(&expires, "expires", time.Hour, "how long the token is valid (at most 168h)")
	return cmd
}

// resolveMachine finds a machine by ID or name among the machines the caller can see.
func resolveMachine(ctx contextT, api *connectapi.ClientWithResponses, ref string) (connectapi.Id, error) {
	if id, err := parseID(ref); err == nil {
		return id, nil
	}
	resp, err := api.ListMachinesWithResponse(ctx, nil)
	if err != nil {
		return connectapi.Id{}, err
	}
	if resp.JSON200 == nil {
		return connectapi.Id{}, apiError(resp.StatusCode(), resp.Body)
	}
	for _, m := range resp.JSON200.Items {
		if strings.EqualFold(m.Name, ref) {
			return m.Id, nil
		}
	}
	return connectapi.Id{}, &clierr.Error{Exit: clierr.ExitNotFound, Code: "machine_not_found", Message: msg.T("no_machine", ref)}
}

func yesNo(b bool) string {
	if b {
		return msg.T("yes")
	}
	return msg.T("no")
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
