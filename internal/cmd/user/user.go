// Package user implements `hsulab user`: Portal account administration. Every command maps to
// the administrator endpoints the web interface uses, so non-administrators get the server's
// 403 rather than a client-side guess.
package user

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

const usersPath = "/api/v1/admin/users"

type service struct{ client *api.Client }

func newService(f *cmdutil.Factory) (service, error) {
	client, err := f.Portal()
	return service{client: client}, err
}

// resolve finds a user by ID, username or email.
func (s service) resolve(ctx context.Context, ref string) (*portal.User, error) {
	if looksLikeUUID(ref) {
		u := &portal.User{}
		return u, s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: usersPath + "/" + ref}, u)
	}
	page := &portal.UserPage{}
	if err := s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: usersPath, Query: url.Values{"query": {ref}}}, page); err != nil {
		return nil, err
	}
	for _, item := range page.Items {
		if strings.EqualFold(item.Username, ref) || strings.EqualFold(string(item.Email), ref) {
			u := &portal.User{}
			return u, s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: usersPath + "/" + item.Id.String()}, u)
		}
	}
	return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_account", ref), Hint: msg.T("hint_user_list")}
}

func looksLikeUUID(s string) bool {
	return len(s) == 36 && strings.Count(s, "-") == 4
}

// NewCmd returns `hsulab user`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "user",
		Aliases: []string{"users"},
		Short:   "Manage Portal accounts and their roles (administrators)",
		Example: `  hsulab user list --query alice
  hsulab user get alice
  hsulab user update alice --add-role website:editor
  hsulab user delete alice --dry-run`,
	}
	cmd.AddCommand(newListCmd(f), newGetCmd(f), newCreateCmd(f), newUpdateCmd(f),
		newStatusCmd(f, "disable", "DISABLED"), newStatusCmd(f, "enable", "ACTIVE"),
		newInviteCmd(f), newSecurityCmd(f), newResetMFACmd(f), newDeleteCmd(f))
	return cmd
}

// userRow is what the account table shows; the list and the single-account answers are separate types.
type userRow struct {
	username, name, email, status, id string
	roles                             []string
}

func printUsers(t *output.Table, users []userRow) {
	t.Header(msg.T("col_username"), msg.T("col_name"), msg.T("col_email"), msg.T("col_status"), msg.T("col_roles"), "ID")
	for _, u := range users {
		t.Row(u.username, u.name, u.email, u.status, strings.Join(u.roles, ","), u.id)
	}
}

func rowOf(u portal.User) userRow {
	return userRow{u.Username, u.DisplayName, string(u.Email), string(u.Status), u.Id.String(), u.Roles}
}

func listRows(items []portal.UserListItem) []userRow {
	rows := make([]userRow, len(items))
	for i, u := range items {
		rows[i] = userRow{u.Username, u.DisplayName, string(u.Email), string(u.Status), u.Id.String(), u.Roles}
	}
	return rows
}

func newListCmd(f *cmdutil.Factory) *cobra.Command {
	var query string
	var all bool
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List accounts",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			var users []portal.UserListItem
			params := url.Values{}
			if query != "" {
				params.Set("query", query)
			}
			for {
				page := &portal.UserPage{}
				if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodGet, Path: usersPath, Query: params}, page); err != nil {
					return err
				}
				users = append(users, page.Items...)
				if page.NextCursor == nil {
					break
				}
				if !all {
					cmdutil.MorePages(f.IOStreams)
					break
				}
				params.Set("before", page.NextCursor.String())
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(users, func(t *output.Table) { printUsers(t, listRows(users)) })
		},
	}
	cmd.Flags().StringVar(&query, "query", "", "filter by username, name or email")
	cmd.Flags().BoolVar(&all, "all", false, "every account; without it only the first page")
	return cmd
}

func newGetCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "get <id|username|email>",
		Short: "Show one account",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			u, err := svc.resolve(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(u, func(t *output.Table) {
				t.Field(msg.T("label_username"), u.Username)
				t.Field(msg.T("label_name"), u.DisplayName)
				t.Field(msg.T("label_email"), string(u.Email))
				t.Field(msg.T("label_status"), string(u.Status))
				t.Field(msg.T("label_roles"), strings.Join(u.Roles, ", "))
				if u.NasTier != nil {
					t.Field(msg.T("label_nas"), string(*u.NasTier))
				}
				t.Field("ID", u.Id.String())
			})
		},
	}
}

func nasTier(value string) (any, error) {
	switch strings.ToLower(value) {
	case "", "none":
		return nil, nil
	case "member":
		return "MEMBER", nil
	case "admin":
		return "ADMIN", nil
	}
	return nil, clierr.UsageError("%s", msg.T("bad_nas"))
}

func newCreateCmd(f *cmdutil.Factory) *cobra.Command {
	var username, email, name, nas string
	var roles []string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create an account and send its activation invitation",
		Long: `Create a pending account. The Portal emails an activation invitation to the address;
the person verifies it and registers a passkey or other sign-in method.`,
		Example: `  hsulab user create --username alice --email alice@example.edu --name "Alice Chen" --role member --role website:member`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			tier, err := nasTier(nas)
			if err != nil {
				return err
			}
			body := map[string]any{"username": username, "email": email, "displayName": name, "roles": nonNil(roles), "nasTier": tier}
			svc, err := newService(f)
			if err != nil {
				return err
			}
			created := &portal.CreatedUser{}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: usersPath, Body: body}, created); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(created, func(t *output.Table) {
				t.Field(msg.T("label_created"), created.Username)
				t.Field(msg.T("label_invitation"), string(created.Invitation))
				t.Field("ID", created.Id.String())
			})
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&username, "username", "", "unique username (required)")
	flags.StringVar(&email, "email", "", "email address for activation and sign-in codes (required)")
	flags.StringVar(&name, "name", "", "display name (required)")
	flags.StringSliceVar(&roles, "role", nil, "role to grant, e.g. member, website:editor (repeatable)")
	flags.StringVar(&nas, "nas", "none", "NAS access: none, member or admin")
	for _, required := range []string{"username", "email", "name"} {
		_ = cmd.MarkFlagRequired(required)
	}
	return cmd
}

func newUpdateCmd(f *cmdutil.Factory) *cobra.Command {
	var addRoles, removeRoles, setRoles []string
	var nas string
	cmd := &cobra.Command{
		Use:   "update <id|username|email>",
		Short: "Change an account's roles or NAS access",
		Example: `  hsulab user update alice --add-role website:editor
  hsulab user update alice --remove-role admin
  hsulab user update alice --nas member`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			u, err := svc.resolve(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			body := map[string]any{}
			flags := cmd.Flags()
			if flags.Changed("role") || flags.Changed("add-role") || flags.Changed("remove-role") {
				roles := slices.Clone(u.Roles)
				if flags.Changed("role") {
					roles = nonNil(setRoles)
				}
				for _, r := range addRoles {
					if !slices.Contains(roles, r) {
						roles = append(roles, r)
					}
				}
				roles = slices.DeleteFunc(roles, func(r string) bool { return slices.Contains(removeRoles, r) })
				// expectedRoles makes the change fail if someone else changed roles meanwhile.
				body["roles"], body["expectedRoles"] = nonNil(roles), nonNil(u.Roles)
			}
			if flags.Changed("nas") {
				tier, err := nasTier(nas)
				if err != nil {
					return err
				}
				var current any
				if u.NasTier != nil {
					current = string(*u.NasTier)
				}
				body["nasTier"], body["expectedNasTier"] = tier, current
			}
			if len(body) == 0 {
				return clierr.UsageError("%s", msg.T("nothing_to_change"))
			}
			return patchUser(cmd.Context(), f, svc, u, body)
		},
	}
	flags := cmd.Flags()
	flags.StringSliceVar(&setRoles, "role", nil, "replace all roles")
	flags.StringSliceVar(&addRoles, "add-role", nil, "grant a role (repeatable)")
	flags.StringSliceVar(&removeRoles, "remove-role", nil, "revoke a role (repeatable)")
	flags.StringVar(&nas, "nas", "", "NAS access: none, member or admin")
	return cmd
}

func patchUser(ctx context.Context, f *cmdutil.Factory, svc service, u *portal.User, body map[string]any) error {
	updated := &portal.User{}
	if err := svc.client.Do(ctx, api.Request{Method: http.MethodPatch, Path: usersPath + "/" + u.Id.String(), Body: body}, updated); err != nil {
		return err
	}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(updated, func(t *output.Table) { printUsers(t, []userRow{rowOf(*updated)}) })
}

func newStatusCmd(f *cmdutil.Factory, verb, status string) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   verb + " <id|username|email>",
		Short: map[string]string{"disable": "Disable an account and end its sessions", "enable": "Re-enable a disabled account"}[verb],
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			u, err := svc.resolve(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if verb == "disable" {
				if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_disable", u.Username, u.Email)); err != nil {
					return err
				}
			}
			return patchUser(cmd.Context(), f, svc, u, map[string]any{"status": status})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func newInviteCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "invite <id|username|email>",
		Short: "Send the activation invitation again",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			u, err := svc.resolve(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: usersPath + "/" + u.Id.String() + "/invitation"}, nil); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"id": u.Id, "invited": true}, func(t *output.Table) { t.Field(msg.T("label_invitation_sent"), string(u.Email)) })
		},
	}
}

func newSecurityCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "security <id|username|email>",
		Short: "Show an account's sign-in methods and active sessions",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			u, err := svc.resolve(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			security := &portal.UserSecurity{}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodGet, Path: usersPath + "/" + u.Id.String() + "/security"}, security); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(security, func(t *output.Table) {
				t.Field(msg.T("label_passkeys"), strconv.Itoa(security.Passkeys))
				t.Field(msg.T("label_totp"), strconv.FormatBool(security.TotpEnabled))
				t.Field(msg.T("label_recovery"), strconv.Itoa(security.RecoveryCodesRemaining))
				t.Field(msg.T("label_sessions"), strconv.Itoa(security.ActiveSessions))
				t.Field(msg.T("label_identities"), strconv.Itoa(len(security.Identities)))
			})
		},
	}
}

func newResetMFACmd(f *cmdutil.Factory) *cobra.Command {
	var reason string
	var yes bool
	cmd := &cobra.Command{
		Use:   "reset-mfa <id|username|email>",
		Short: "Reset an account's second factors and require re-enrolment",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			u, err := svc.resolve(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_reset_mfa", u.Username)); err != nil {
				return err
			}
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPost, Path: usersPath + "/" + u.Id.String() + "/mfa/reset",
				Body: portal.ResetMfa{Reason: reason},
			}, nil); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"id": u.Id, "mfaReset": true}, func(t *output.Table) { t.Field(msg.T("label_mfa_reset"), u.Username) })
		},
	}
	cmd.Flags().StringVar(&reason, "reason", "", "reason recorded in the audit log (required)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	_ = cmd.MarkFlagRequired("reason")
	return cmd
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
