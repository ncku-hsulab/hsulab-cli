package user

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

const rolesPath = "/api/v1/admin/roles"

// NewRoleCmd returns `hsulab role`: team roles (系統設定 › 角色), administrators only.
func NewRoleCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "role",
		Short: "Manage team roles (administrators)",
		Long: `Team roles group people, for example a research group. A team role can own an application
(` + "`hsulab app owner set <app> --role <key>`" + `): everyone holding it manages the app. Route sign-in
limits (--access roles --role <key>) accept team roles too.

System roles (admin, member, …) are listed but can't be renamed, deleted or given members here;
change a person's system roles with ` + "`hsulab user update`" + `. A role is named by its key (such as
team:0a1b2c3d, fixed when it is created), its name or its ID.`,
		Example: `  hsulab role list
  hsulab role create 影像組
  hsulab role members add 影像組 ada bob
  hsulab role get 影像組
  hsulab role rename team:0a1b2c3d 影像處理組
  hsulab role delete 影像處理組`,
	}
	cmd.AddCommand(newRoleListCmd(f), newRoleGetCmd(f), newRoleCreateCmd(f), newRoleRenameCmd(f), newRoleMembersCmd(f), newRoleDeleteCmd(f))
	return cmd
}

func (s service) roles(ctx context.Context) ([]portal.Role, error) {
	out := &struct {
		Roles []portal.Role `json:"roles"`
	}{}
	return out.Roles, s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: rolesPath}, out)
}

// findRole finds a role by key, ID or name (any case).
func (s service) findRole(ctx context.Context, ref string) (*portal.Role, error) {
	roles, err := s.roles(ctx)
	if err != nil {
		return nil, err
	}
	for i, r := range roles {
		if r.Key == ref || r.Id.String() == ref || strings.EqualFold(r.Name, ref) {
			return &roles[i], nil
		}
	}
	return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_role", ref), Hint: msg.T("hint_role_list")}
}

// explainRoleError adds what to do for the Portal's role errors.
func explainRoleError(err error) error {
	hints := map[string]string{
		"system_role":    msg.T("hint_system_role"),
		"name_taken":     msg.T("hint_name_taken"),
		"unknown_person": msg.T("hint_unknown_person"),
	}
	for code, hint := range hints {
		if api.IsCode(err, code) {
			e := clierr.AsError(err)
			e.Hint = hint
			return e
		}
	}
	return err
}

func roleKind(r portal.Role) string {
	if r.Team {
		return msg.T("role_team")
	}
	return msg.T("role_system")
}

func newRoleListCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List team roles (newest first), then system roles",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			roles, err := svc.roles(cmd.Context())
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(roles, func(t *output.Table) {
				t.Header(msg.T("col_key"), msg.T("col_name"), msg.T("col_kind"), msg.T("col_members"), msg.T("col_owned_apps"))
				for _, r := range roles {
					t.Row(r.Key, r.Name, roleKind(r), strconv.Itoa(r.Members), strconv.Itoa(r.Apps))
				}
			})
		},
	}
}

func (s service) roleDetail(ctx context.Context, r *portal.Role) (*portal.RoleDetail, error) {
	out := &portal.RoleDetail{}
	return out, s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: rolesPath + "/" + r.Id.String()}, out)
}

func newRoleGetCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "get <role>",
		Short: "Show a role's members and the applications it owns",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			r, err := svc.findRole(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			d, err := svc.roleDetail(cmd.Context(), r)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(d, func(t *output.Table) {
				people := make([]string, 0, len(d.People))
				for _, p := range d.People {
					people = append(people, fmt.Sprintf("%s (%s)", p.Name, p.Username))
				}
				apps := make([]string, 0, len(d.OwnedApps))
				for _, a := range d.OwnedApps {
					apps = append(apps, a.Name)
				}
				t.Field(msg.T("label_name"), d.Name)
				t.Field(msg.T("label_key"), d.Key)
				t.Field(msg.T("label_kind"), roleKind(*r))
				t.Field(msg.T("label_members"), dash(strings.Join(people, ", ")))
				t.Field(msg.T("label_owned_apps"), dash(strings.Join(apps, ", ")))
				t.Field("ID", d.Id.String())
			})
		},
	}
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func newRoleCreateCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "create <name>",
		Short: "Create a team role (its key is generated)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			r := &portal.Role{}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: rolesPath, Body: portal.RoleInput{Name: args[0]}}, r); err != nil {
				return explainRoleError(err)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(r, func(t *output.Table) {
				t.Field(msg.T("label_created"), r.Name)
				t.Field(msg.T("label_key"), r.Key)
			})
		},
	}
}

func newRoleRenameCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "rename <role> <new-name>",
		Short: "Rename a team role (its key stays)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			r, err := svc.findRole(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPatch, Path: rolesPath + "/" + r.Id.String(), Body: portal.RoleInput{Name: args[1]}}, nil); err != nil {
				return explainRoleError(err)
			}
			return printRoleDone(f, r, msg.T("label_renamed"), args[1])
		},
	}
}

func printRoleDone(f *cmdutil.Factory, r *portal.Role, label, value string) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(map[string]any{"role": r.Key, "id": r.Id, "result": value}, func(t *output.Table) {
		t.Field(label, value)
		t.Field(msg.T("label_key"), r.Key)
	})
}

func newRoleMembersCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "members",
		Short: "Add people to a team role or remove them",
		Long: `Members of a team role manage the applications the role owns. ` + "`hsulab role get <role>`" + ` lists
the members.`,
	}
	add := &cobra.Command{
		Use:   "add <role> <user>...",
		Short: "Add people (username, email or ID) to a team role",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return changeMembers(cmd, f, args, true, false)
		},
	}
	var yes bool
	remove := &cobra.Command{
		Use:   "remove <role> <user>...",
		Short: "Remove people from a team role (they stop managing the apps it owns)",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return changeMembers(cmd, f, args, false, yes)
		},
	}
	remove.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.AddCommand(add, remove)
	return cmd
}

// changeMembers adds or removes each person in turn. People are looked up first, so a typo
// changes nothing.
func changeMembers(cmd *cobra.Command, f *cmdutil.Factory, args []string, add, yes bool) error {
	ctx := cmd.Context()
	svc, err := newService(f)
	if err != nil {
		return err
	}
	r, err := svc.findRole(ctx, args[0])
	if err != nil {
		return err
	}
	people := make([]*portal.User, 0, len(args)-1)
	names := make([]string, 0, len(args)-1)
	for _, ref := range args[1:] {
		u, err := svc.resolve(ctx, ref)
		if err != nil {
			return err
		}
		people = append(people, u)
		names = append(names, u.Username)
	}
	if !add {
		d, err := svc.roleDetail(ctx, r)
		if err != nil {
			return err
		}
		question := msg.T("confirm_remove_members", strings.Join(names, ", "), r.Name)
		if len(d.OwnedApps) > 0 {
			apps := make([]string, 0, len(d.OwnedApps))
			for _, a := range d.OwnedApps {
				apps = append(apps, a.Name)
			}
			question = msg.T("confirm_remove_members_apps", strings.Join(names, ", "), r.Name, strings.Join(apps, ", "))
		}
		if err := cmdutil.Confirm(f.IOStreams, yes, question); err != nil {
			return err
		}
	}
	for _, u := range people {
		req := api.Request{Method: http.MethodPost, Path: rolesPath + "/" + r.Id.String() + "/members", Body: map[string]string{"userId": u.Id.String()}}
		if !add {
			req = api.Request{Method: http.MethodDelete, Path: rolesPath + "/" + r.Id.String() + "/members/" + u.Id.String()}
		}
		if err := svc.client.Do(ctx, req, nil); err != nil {
			return explainRoleError(err)
		}
	}
	label := msg.T("label_members_added")
	if !add {
		label = msg.T("label_members_removed")
	}
	return printRoleDone(f, r, label, strings.Join(names, ", "))
}

func newRoleDeleteCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "delete <role>",
		Short: "Delete a team role, after showing everything that uses it",
		Long: `Shows what deleting the role changes (members, applications it owns, which then become
administrator-managed, applications and directory entries limited to it, mailboxes and links),
then asks. --yes skips the question.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			svc, err := newService(f)
			if err != nil {
				return err
			}
			r, err := svc.findRole(ctx, args[0])
			if err != nil {
				return err
			}
			d := &portal.RoleDeletion{}
			if err := svc.client.Do(ctx, api.Request{Method: http.MethodGet, Path: rolesPath + "/" + r.Id.String() + "/deletion"}, d); err != nil {
				return explainRoleError(err)
			}
			fmt.Fprintln(f.IOStreams.ErrOut, deletionText(d))
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_delete_role", r.Name)); err != nil {
				return err
			}
			if err := svc.client.Do(ctx, api.Request{Method: http.MethodPost, Path: rolesPath + "/" + r.Id.String() + "/delete"}, nil); err != nil {
				return explainRoleError(err)
			}
			return printRoleDone(f, r, msg.T("label_deleted"), r.Name)
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

// deletionText lists what deleting a role changes, one line per kind, leaving out empty ones.
func deletionText(d *portal.RoleDeletion) string {
	names := func(items []struct {
		Id   openapi_types.UUID `json:"id"` //nolint:revive // the generated RoleDeletion item type
		Name string             `json:"name"`
	},
	) string {
		out := make([]string, 0, len(items))
		for _, i := range items {
			out = append(out, i.Name)
		}
		return strings.Join(out, ", ")
	}
	lines := []string{msg.T("deletion_title", d.Name), msg.T("deletion_members", d.Members)}
	for _, part := range []struct {
		key  string
		list string
	}{
		{"deletion_owned", names(d.OwnedApps)},
		{"deletion_access", names(d.AccessApps)},
		{"deletion_directory", names(d.DirectoryApps)},
		{"deletion_mailboxes", names(d.Mailboxes)},
		{"deletion_links", names(d.Links)},
	} {
		if part.list != "" {
			lines = append(lines, msg.T(part.key, part.list))
		}
	}
	return strings.Join(lines, "\n")
}
