package user

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

func newDeleteCmd(f *cmdutil.Factory) *cobra.Command {
	var yes, dryRun bool
	cmd := &cobra.Command{
		Use:   "delete <id|username|email>",
		Short: "Delete an account, after showing everything it takes with it",
		Long: `Delete an account. The Portal's preview is shown first: what is deleted with the account,
what the administrator role takes over and what stays. Then it asks you to type the username.

--yes skips the question once you have reviewed the preview; --dry-run shows the preview and
stops. Deleting needs a recent Passkey check, which an API token or a CLI sign-in cannot give,
so the Portal refuses the deletion here. Delete the member in the web Portal instead:
成員 → 總覽 → 刪除成員.`,
		Example: `  hsulab user delete alice --dry-run   # preview only
  hsulab user delete alice             # preview, then type alice to confirm
  hsulab user delete alice --yes       # after reviewing the preview`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			svc, err := newService(f)
			if err != nil {
				return err
			}
			u, err := svc.resolve(ctx, args[0])
			if err != nil {
				return err
			}
			base := strings.TrimRight(svc.client.BaseURL, "/")
			d := &portal.UserDeletion{}
			if err := svc.client.Do(ctx, api.Request{Method: http.MethodGet, Path: usersPath + "/" + u.Id.String() + "/deletion"}, d); err != nil {
				return explainDeleteError(err, base)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			if dryRun {
				return printer.Print(d, func(t *output.Table) {
					removed, changed, kept := deletionGroups(d)
					t.Field(msg.T("delete_group_removed"), strings.Join(removed, "；"))
					if len(changed) > 0 {
						t.Field(msg.T("delete_group_changed"), strings.Join(changed, "；"))
					}
					t.Field(msg.T("delete_group_kept"), strings.Join(kept, "；"))
				})
			}
			fmt.Fprintln(f.IOStreams.ErrOut, userDeletionText(d))
			if err := confirmUsername(ctx, f, yes, u.Username); err != nil {
				return err
			}
			deleted := &portal.UserDeleted{}
			if err := svc.client.Do(ctx, api.Request{Method: http.MethodPost, Path: usersPath + "/" + u.Id.String() + "/delete", Body: map[string]any{}}, deleted); err != nil {
				return explainDeleteError(err, base)
			}
			result := map[string]any{
				"id": u.Id, "username": u.Username, "deleted": deleted.Ok,
				"nasQueued": deleted.NasQueued, "appsHandedOver": deleted.AppsHandedOver, "mailboxesHandedOver": deleted.MailboxesHandedOver,
			}
			return printer.Print(result, func(t *output.Table) {
				t.Field(msg.T("label_deleted"), u.Username)
				if deleted.NasQueued {
					t.Field(msg.T("delete_label_nas_queued"), msg.T("delete_label_nas_pending"))
				}
				t.Field(msg.T("delete_label_apps"), strconv.Itoa(deleted.AppsHandedOver))
				t.Field(msg.T("delete_label_mailboxes"), strconv.Itoa(deleted.MailboxesHandedOver))
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for the username, after reviewing the preview")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "show what would be deleted and stop")
	return cmd
}

// confirmUsername asks for the username itself, not y/n: deleting an account is not reversible.
func confirmUsername(ctx context.Context, f *cmdutil.Factory, yes bool, username string) error {
	if yes {
		return nil
	}
	if !f.IOStreams.CanPrompt() {
		return clierr.UsageError("%s", msg.T("delete_needs_yes"))
	}
	answer, err := cmdutil.Answer(ctx, f.IOStreams, func() {
		_, _ = fmt.Fprint(f.IOStreams.ErrOut, msg.T("delete_confirm_name", username))
	})
	if err != nil {
		return err
	}
	if answer != username {
		cmdutil.Status(f.IOStreams, "%s", msg.T("delete_name_mismatch"))
		return clierr.ErrCanceled
	}
	return nil
}

// explainDeleteError maps the Portal's refusals of a deletion to messages that say what to do next.
// Other errors pass through unchanged.
func explainDeleteError(err error, portalURL string) error {
	var mapped *clierr.Error
	switch {
	case api.IsCode(err, "recent_login_required"):
		mapped = &clierr.Error{
			Exit: clierr.ExitForbidden, Code: "recent_login_required",
			Message: msg.T("delete_recent_login"), Hint: msg.T("delete_recent_login_hint", portalURL+"/admin/users"),
		}
	case api.IsCode(err, "cannot_delete_self"):
		mapped = &clierr.Error{Exit: clierr.ExitForbidden, Code: "cannot_delete_self", Message: msg.T("delete_self_refused")}
	case api.IsCode(err, "forbidden"):
		mapped = &clierr.Error{
			Exit: clierr.ExitForbidden, Code: "forbidden",
			Message: msg.T("delete_forbidden"), Hint: msg.T("delete_forbidden_hint"),
		}
	case api.IsCode(err, "not_found"):
		mapped = &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("delete_not_found")}
	case api.IsCode(err, "unauthorized"):
		mapped = &clierr.Error{
			Exit: clierr.ExitAuth, Code: "unauthorized",
			Message: msg.T("delete_unauthorized"), Hint: msg.T("delete_unauthorized_hint"),
		}
	default:
		return err
	}
	mapped.Err = err
	return mapped
}

// userDeletionText is the zh-Hant preview for people: the title, then one group per heading.
func userDeletionText(d *portal.UserDeletion) string {
	removed, changed, kept := deletionGroups(d)
	lines := []string{msg.T("delete_title", d.User.Username, d.User.DisplayName)}
	if d.Self {
		lines = append(lines, "  "+msg.T("delete_self_note"))
	}
	for _, group := range []struct {
		heading string
		items   []string
	}{
		{msg.T("delete_group_removed") + "：", removed},
		{msg.T("delete_group_changed") + "：", changed},
		{msg.T("delete_group_kept") + "：", kept},
	} {
		if len(group.items) == 0 {
			continue
		}
		lines = append(lines, group.heading)
		for _, item := range group.items {
			lines = append(lines, "  - "+item)
		}
	}
	return strings.Join(lines, "\n")
}

// deletionGroups sorts the preview into the three groups the web sheet uses, one short line each.
func deletionGroups(d *portal.UserDeletion) (removed, changed, kept []string) {
	removed = []string{msg.T("delete_account", d.User.Username)}
	if d.Sessions > 0 {
		removed = append(removed, msg.T("delete_sessions", d.Sessions))
	}
	if d.Passkeys > 0 {
		removed = append(removed, msg.T("delete_passkeys", d.Passkeys))
	}
	if d.AutomationKeys > 0 {
		removed = append(removed, msg.T("delete_automation_keys", d.AutomationKeys))
	}
	if d.ApiTokens > 0 {
		removed = append(removed, msg.T("delete_api_tokens", d.ApiTokens))
	}
	if d.AccessTokens > 0 {
		removed = append(removed, msg.T("delete_access_tokens", d.AccessTokens))
	}
	if len(d.Roles) > 0 {
		removed = append(removed, msg.T("delete_roles", few(d.Roles)))
	}
	if len(d.SignInLinks) > 0 {
		removed = append(removed, msg.T("delete_sign_in_links", providerNames(d.SignInLinks)))
	}
	if contains(d.SignInLinks, "GITHUB") {
		removed = append(removed, msg.T("delete_github_membership"))
	}
	if d.Nas != nil {
		removed = append(removed, msg.T("delete_nas", d.Nas.Username))
	}
	if d.SharedMailboxes > 0 {
		removed = append(removed, msg.T("delete_shared_mailboxes", d.SharedMailboxes))
	}
	if d.PushDevices > 0 {
		removed = append(removed, msg.T("delete_devices", d.PushDevices))
	} else {
		removed = append(removed, msg.T("delete_notifications"))
	}
	if d.User.Kind == "PERSON" {
		removed = append(removed, msg.T("delete_connect"))
	}

	var others []string
	for _, app := range d.Apps {
		if app.MemberZone && app.Hostname != nil {
			changed = append(changed, msg.T("delete_route", *app.Hostname))
			continue
		}
		others = append(others, "「"+app.Name+"」")
	}
	if len(others) > 0 {
		changed = append(changed, msg.T("delete_apps", few(others)))
	}
	for _, box := range d.Mailboxes {
		changed = append(changed, msg.T("delete_mailbox", box.Address))
	}
	if d.Machines > 0 {
		changed = append(changed, msg.T("delete_machines", d.Machines))
	}

	kept = []string{msg.T("delete_audit")}
	if d.Announcements > 0 {
		kept = append(kept, msg.T("delete_announcements", d.Announcements))
	}
	return removed, changed, kept
}

// few lists up to three names and then "等 N 個", so a long list stays on one line.
func few(names []string) string {
	if len(names) <= 3 {
		return strings.Join(names, "、")
	}
	return msg.T("delete_more", strings.Join(names[:3], "、"), len(names)-3)
}

func providerNames(links []string) string {
	names := make([]string, 0, len(links))
	for _, link := range links {
		switch link {
		case "GITHUB":
			names = append(names, "GitHub")
		case "GOOGLE":
			names = append(names, "Google")
		default:
			names = append(names, link)
		}
	}
	return strings.Join(names, "、")
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
