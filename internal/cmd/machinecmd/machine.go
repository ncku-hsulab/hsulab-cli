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
	"github.com/mdp/qrterminal/v3"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// NewCmd returns `hsulab machine`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "machine",
		Short: "Enroll and manage machines running hsulabd (HsuLab Connect)",
		Long: `A machine is a computer or server enrolled with HsuLab Connect. Its hsulabd daemon
holds the machine key; Connect stores only the public key and the signed policy.

Enroll over SSH from your computer (preferred): ` + "`hsulab machine add --ssh user@host`" + `.
On the machine itself, without SSH: ` + "`sudo hsulab machine add`" + ` (device code and QR).
未指定 --name 時，機器名稱取自電腦名稱（--ssh 則取遠端主機名稱）；互動模式下可以確認或修改。`,
	}
	cmd.AddCommand(newAddCmd(f), newListCmd(f), newShowCmd(f), newRemoveCmd(f), newRenameCmd(), newJoinTokenCmd(f), newAccountsCmd(f), newResetLockCmd(f), newRequestsCmd(f))
	return cmd
}

func newAddCmd(f *cmdutil.Factory) *cobra.Command {
	var target, name, kind, joinSecret string
	var yes bool
	cmd := &cobra.Command{
		Use:   "add",
		Short: "Enroll this computer or a remote machine with HsuLab Connect",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if joinSecret != "" && kind != "LAB" {
				return clierr.UsageError("--join-secret enrolls a LAB machine: add --kind LAB")
			}
			nameArg := ""
			if name != "" {
				nameArg = " --name " + name
			}
			if target == "" {
				if !isRoot() {
					return clierr.UsageError("choose a method: `hsulab machine add --ssh user@host%s` from your computer, or `sudo hsulab machine add%s` on the machine", nameArg, nameArg)
				}
			}
			ctx := cmd.Context()
			var res enrollResult
			var err error
			switch {
			case target != "":
				var key *deviceKey
				var api *connectapi.ClientWithResponses
				if key, err = enrollmentKey(f); err != nil {
					return err
				}
				if api, err = newConnect(f); err != nil {
					return err
				}
				if name == "" {
					if name, err = chooseSSHName(ctx, systemSSH{}, api, f.IOStreams, yes, target); err != nil {
						return err
					}
				}
				res, err = enrollSSH(ctx, systemSSH{}, api, key, target, name, kind, joinSecret, time.Now)
			case name != "":
				// Method A runs on the machine, which has no Portal sign-in. Connect's enrollment endpoints
				// take the poll secret instead of a token.
				res, err = enrollLocal(ctx, f, name, kind, joinSecret, yes)
			default:
				res, err = enrollLocalNamed(ctx, f, kind, joinSecret, yes)
			}
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(res, func(t *output.Table) {
				t.Field("Machine", res.Name+" ("+res.MachineID+")")
				if res.MachineWords != "" {
					t.Field("Machine words", res.MachineWords)
				}
				if res.SignerWords != "" {
					t.Field("Signer chain words", res.SignerWords)
				}
			})
		},
	}
	cmd.Flags().StringVar(&target, "ssh", "", "enroll over SSH: user@host (run from your computer)")
	cmd.Flags().StringVar(&name, "name", "", "機器名稱（DNS 標籤，例如 gpu1）；省略時自動產生")
	cmd.Flags().StringVar(&kind, "kind", "PERSONAL", "PERSONAL or LAB")
	cmd.Flags().StringVar(&joinSecret, "join-secret", "", "LAB only: the secret of a signed join token (its administrator signers approve the machine)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	_ = cmd.RegisterFlagCompletionFunc("kind", cobra.FixedCompletions([]string{"PERSONAL", "LAB"}, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

// enrollLocal runs method A on this machine: it needs the local daemon's public key first.
func enrollLocal(ctx contextT, f *cmdutil.Factory, name, kind, joinSecret string, yes bool) (enrollResult, error) {
	api, err := connectapi.NewClientWithResponses(connectapi.ServerURL(), connectapi.WithHTTPClient(f.HTTP()))
	if err != nil {
		return enrollResult{}, err
	}
	var id localapi.Identity
	if err := localapi.NewClient(localapi.Endpoint).Get(ctx, "identity", &id); err != nil {
		return enrollResult{}, &clierr.Error{Exit: clierr.ExitNotFound, Code: "daemon_not_running", Message: "hsulabd is not running here: " + err.Error(), Hint: "run `sudo hsulab daemon install` first"}
	}
	words, err := machineWords(id.Ed25519)
	if err != nil {
		return enrollResult{}, err
	}
	show := func(url, code string) error {
		fmt.Fprintf(f.IOStreams.ErrOut, "Open this link on your signed-in computer, or scan the code:\n%s\nDevice code: %s\n", url, code)
		fmt.Fprintf(f.IOStreams.ErrOut, "Machine key: %s\nMachine words: %s\nCompare these words with the approval page before you approve.\n", id.MachineKeyID, words)
		qrterminal.GenerateHalfBlock(url, qrterminal.L, f.IOStreams.ErrOut)
		return nil
	}
	// The daemon pins version 1 only after this local confirmation (PROTOCOL.md 12.1, S5 follow-ups).
	confirm := func(signerWords string) error {
		fmt.Fprintf(f.IOStreams.ErrOut, "Signer chain words: %s\n", signerWords)
		return cmdutil.Confirm(f.IOStreams, yes, "Do the signer chain words match the approval page?")
	}
	pin := func(ctx contextT, signers []policy.SignerChain, envelope json.RawMessage, machineProof []policy.Envelope) error {
		body, err := core.GenesisJSON(signers, envelope, machineProof)
		if err != nil {
			return err
		}
		var out map[string]uint64
		if err := localapi.NewClient(localapi.Endpoint).Post(ctx, "genesis", body, &out); err != nil {
			return &clierr.Error{Exit: clierr.ExitInvalid, Code: "genesis_rejected", Message: err.Error()}
		}
		return nil
	}
	return enrollDevice(ctx, api, id.Ed25519, id.X25519, name, kind, joinSecret, f.IOStreams.ErrOut, show, 3*time.Second, confirm, pin)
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
				t.Header("NAME", "KIND", "ONLINE", "OS", "VERSION", "POLICY")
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
				t.Field("Name", m.Name)
				t.Field("Kind", string(m.Kind))
				t.Field("Online", yesNo(m.Online))
				t.Field("Version", deref(m.DaemonVersion))
				t.Field("Policy", strconv.Itoa(m.PolicyVersion))
				t.Field("Services", strconv.Itoa(len(m.Services)))
				t.Field("Grants", strconv.Itoa(len(m.Grants)))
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
			fmt.Fprintf(f.IOStreams.ErrOut, "Removing %s will revoke %d grants, delete %d routes and keep %d local accounts.\n",
				args[0], len(preview.JSON200.Grants), len(preview.JSON200.Routes), len(preview.JSON200.LocalAccounts))
			if err := cmdutil.Confirm(f.IOStreams, yes, "Remove "+args[0]+"?"); err != nil {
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
			return printer.Print(map[string]any{"removed": true, "machine": args[0]}, func(t *output.Table) { t.Field("Result", "removed "+args[0]) })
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
				Message: "Connect's API has no rename operation yet",
				Hint:    "a contract change is needed in hsulab-connect/api/openapi.yaml",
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
				return clierr.UsageError("--count must be between 1 and 1000")
			}
			if expires <= 0 || expires > 7*24*time.Hour {
				return clierr.UsageError("--expires must be above zero and at most 168h")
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
					t.Field("Token", token+"   (shown once)")
					t.Field("Uses", fmt.Sprintf("up to %d", count))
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
	return connectapi.Id{}, &clierr.Error{Exit: clierr.ExitNotFound, Code: "machine_not_found", Message: "no machine named " + ref}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
