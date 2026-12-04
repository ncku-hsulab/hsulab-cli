package application

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/route"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// target resolves the application argument of a command.
func target(cmd *cobra.Command, f *cmdutil.Factory, ref string) (service, *portal.AdminApplication, error) {
	svc, err := newService(f)
	if err != nil {
		return service{}, nil, err
	}
	a, err := svc.find(cmd.Context(), ref)
	return svc, a, err
}

func printDone(f *cmdutil.Factory, value any, label, text string) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(value, func(t *output.Table) { t.Field(label, text) })
}

func newFavoriteCmd(f *cmdutil.Factory) *cobra.Command {
	var off bool
	cmd := &cobra.Command{
		Use:   "favorite <slug|id>",
		Short: "Pin an application to the top of your directory (我的應用), or unpin it with --off",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := f.Portal()
			if err != nil {
				return err
			}
			// Anyone who sees the app in the directory may favorite it, so look it up there.
			var apps []portal.DirectoryApplication
			if err := client.Do(cmd.Context(), api.Request{Method: http.MethodGet, Path: "/api/v1/apps"}, &apps); err != nil {
				return err
			}
			for _, a := range apps {
				if a.Slug == args[0] || a.Id.String() == args[0] {
					if err := client.Do(cmd.Context(), api.Request{
						Method: http.MethodPost, Path: "/api/v1/apps/" + a.Id.String() + "/favorite", Body: map[string]bool{"favorite": !off},
					}, nil); err != nil {
						return err
					}
					label := msg.T("label_favorited")
					if off {
						label = msg.T("label_unfavorited")
					}
					return printDone(f, map[string]any{"id": a.Id, "favorite": !off}, label, a.Name)
				}
			}
			return &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("not_in_directory", args[0])}
		},
	}
	cmd.Flags().BoolVar(&off, "off", false, "remove it from your favorites")
	return cmd
}

func newCategoriesCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "categories",
		Short: "List the directory categories (for --category)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.Portal()
			if err != nil {
				return err
			}
			out := &portal.ApplicationCategories{}
			if err := client.Do(cmd.Context(), api.Request{Method: http.MethodGet, Path: "/api/v1/admin/app-categories"}, out); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(out, func(t *output.Table) {
				t.Header(msg.T("col_category"))
				for _, c := range out.Categories {
					t.Row(c)
				}
			})
		},
	}
}

func newOwnerCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "owner",
		Short: "See who an application can be handed to, and hand it on (負責人)",
		Long: `Every application has an owner (負責人): one person, or one team role (everyone holding it
manages the app). Without one it is managed by administrators only. The owner or an
administrator hands it on to someone from ` + "`owner candidates`" + `; an owner can pick only a team
role they hold, and only administrators can make it administrator-managed (--none). Team
roles are managed with ` + "`hsulab role`" + `.`,
		Example: `  hsulab app owner candidates grafana
  hsulab app owner set grafana --person ada
  hsulab app owner set grafana --role team:0a1b2c3d
  hsulab app owner set grafana --none`,
	}
	var search string
	list := &cobra.Command{
		Use:   "candidates <app>",
		Short: "List the people and team roles the application can be handed to",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			out, err := ownerCandidates(cmd.Context(), svc, a, search)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(out, func(t *output.Table) {
				t.Header(msg.T("col_kind"), msg.T("col_name"), msg.T("col_handle"), "ID")
				for _, p := range out.People {
					t.Row(msg.T("owner_kind_person"), p.Name, p.Username, p.Id.String())
				}
				for _, r := range out.Roles {
					t.Row(msg.T("owner_kind_role"), msg.T("role_with_members", r.Name, r.Members), r.Key, r.Id.String())
				}
			})
		},
	}
	list.Flags().StringVar(&search, "query", "", "only people and roles whose name contains this (the Portal lists at most 20 people)")
	var (
		person, role string
		none, yes    bool
	)
	set := &cobra.Command{
		Use:   "set <app> (--person <username|id> | --role <key|name|id> | --none)",
		Short: "Hand the application to a person or a team role (--none: administrators only)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			given := 0
			for _, on := range []bool{person != "", role != "", none} {
				if on {
					given++
				}
			}
			if given != 1 {
				return clierr.UsageError("%s", msg.T("owner_pick_one"))
			}
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			var owner any
			name := msg.T("owner_admins")
			switch {
			case person != "":
				id, label, err := findPerson(cmd.Context(), svc, a, person)
				if err != nil {
					return err
				}
				owner, name = map[string]string{"personId": id}, label
			case role != "":
				id, label, err := findRole(cmd.Context(), svc, a, role)
				if err != nil {
					return err
				}
				owner, name = map[string]string{"roleId": id}, label
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_owner", a.Name, name)); err != nil {
				return err
			}
			updated := &portal.AdminApplication{}
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPatch, Path: appsPath + "/" + a.Id.String(), Body: map[string]any{"owner": owner},
			}, updated); err != nil {
				return explainOwnerError(err, a.Slug)
			}
			return printDone(f, updated, msg.T("label_owner"), ownerText(updated.Owner))
		},
	}
	set.Flags().StringVar(&person, "person", "", "hand it to this person (username or ID)")
	set.Flags().StringVar(&role, "role", "", "hand it to everyone holding this team role (key such as team:0a1b2c3d, name or ID)")
	set.Flags().BoolVar(&none, "none", false, "administrators only (administrators can choose this)")
	set.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.AddCommand(list, set)
	return cmd
}

// ownerCandidates lists who the app can be handed to. The Portal returns at most 20 people; query
// narrows them by name or username.
func ownerCandidates(ctx context.Context, svc service, a *portal.AdminApplication, query string) (*portal.AppOwnerCandidates, error) {
	out := &portal.AppOwnerCandidates{}
	req := api.Request{Method: http.MethodGet, Path: appsPath + "/" + a.Id.String() + "/owner-candidates"}
	if query != "" {
		req.Query = url.Values{"query": {query}}
	}
	return out, svc.client.Do(ctx, req, out)
}

func findPerson(ctx context.Context, svc service, a *portal.AdminApplication, ref string) (string, string, error) {
	query := ref
	if _, err := uuid.Parse(ref); err == nil {
		query = ""
	}
	out, err := ownerCandidates(ctx, svc, a, query)
	if err != nil {
		return "", "", err
	}
	for _, p := range out.People {
		if p.Username == ref || p.Id.String() == ref {
			return p.Id.String(), p.Name, nil
		}
	}
	return "", "", &clierr.Error{
		Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("not_a_candidate", ref, a.Name),
		Hint: msg.T("hint_candidates", a.Slug),
	}
}

func findRole(ctx context.Context, svc service, a *portal.AdminApplication, ref string) (string, string, error) {
	out, err := ownerCandidates(ctx, svc, a, "")
	if err != nil {
		return "", "", err
	}
	for _, r := range out.Roles {
		if r.Key == ref || r.Id.String() == ref || strings.EqualFold(r.Name, ref) {
			return r.Id.String(), msg.T("owner_role_text", r.Name, r.Key), nil
		}
	}
	return "", "", &clierr.Error{
		Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("role_not_candidate", ref, a.Name),
		Hint: msg.T("hint_role_candidates", a.Slug),
	}
}

// explainOwnerError adds what to do for the Portal's owner errors.
func explainOwnerError(err error, slug string) error {
	hints := map[string]string{
		"role_not_held":    msg.T("hint_role_not_held", slug),
		"owner_not_member": msg.T("hint_candidates", slug),
		"unknown_owner":    msg.T("hint_unknown_owner", slug),
		"owner_required":   msg.T("hint_owner_required"),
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

// ownerText is the owner as a person reads it: a name, a team role, or administrators only.
func ownerText(o *portal.AppOwner) string {
	if o == nil {
		return msg.T("owner_admins")
	}
	raw, err := o.MarshalJSON()
	if err != nil {
		return ""
	}
	var v struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
		Key  string `json:"key"`
	}
	if json.Unmarshal(raw, &v) != nil || v.Kind == "" {
		return msg.T("owner_admins")
	}
	if v.Kind == "role" {
		return msg.T("owner_role_text", v.Name, v.Key)
	}
	return v.Name
}

// orderResult is what `app order` reports: the apps it moved, and where it stopped.
type orderResult struct {
	Category string        `json:"category,omitempty"`
	Moved    []orderedApp  `json:"moved"`
	Failed   *orderFailure `json:"failed,omitempty"`
	Pending  []string      `json:"pending,omitempty"`
}

type orderedApp struct {
	Slug string `json:"slug"`
	// After is the app it now follows in its section; empty when it is first.
	After string `json:"after,omitempty"`
}

type orderFailure struct {
	Slug  string `json:"slug"`
	Error string `json:"error"`
}

func newOrderCmd(f *cmdutil.Factory) *cobra.Command {
	var category string
	cmd := &cobra.Command{
		Use:   "order <slug>...",
		Short: "Put applications in this order in the directory",
		Long: `Place the applications in the order given within their directory section (類別): the first
one at the top of its section, each next one right after the one before it in the same section.
The Portal renumbers the section 10, 20, 30… on each move. With --category the apps first move
to that category. One change per app: if a change fails, the command stops, lists the apps it
already moved and exits with the error; run it again to finish.`,
		Example: `  hsulab app order grafana notebook wiki
  hsulab app order --category 監控 grafana prometheus`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := newService(f)
			if err != nil {
				return err
			}
			apps, err := svc.list(cmd.Context(), false)
			if err != nil {
				return err
			}
			chosen := make([]portal.AdminApplication, len(args))
			for i, ref := range args {
				found := false
				for _, a := range apps {
					if a.Slug == ref || a.Id.String() == ref {
						chosen[i], found = a, true
					}
				}
				if !found {
					return &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_application", ref)}
				}
			}
			result := orderResult{Category: category, Moved: []orderedApp{}}
			var failure error
			// last is the app placed last in each section, keyed by category.
			last := map[string]portal.AdminApplication{}
			for i, a := range chosen {
				section := a.Category
				err := error(nil)
				if category != "" && a.Category != category {
					err = svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPatch, Path: appsPath + "/" + a.Id.String(), Body: map[string]any{"category": category}}, nil)
				}
				if category != "" {
					section = category
				}
				var after any
				prev, hasPrev := last[section]
				if hasPrev {
					after = prev.Id.String()
				}
				if err == nil {
					err = svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPut, Path: appsPath + "/" + a.Id.String() + "/position", Body: map[string]any{"after": after}}, nil)
				}
				if err != nil {
					result.Failed = &orderFailure{Slug: args[i], Error: err.Error()}
					result.Pending = args[i+1:]
					failure = err
					break
				}
				moved := orderedApp{Slug: a.Slug}
				if hasPrev {
					moved.After = prev.Slug
				}
				result.Moved = append(result.Moved, moved)
				last[section] = a
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			if err := printer.Print(result, func(t *output.Table) {
				t.Header(msg.T("col_slug"), msg.T("col_position"), msg.T("col_status"))
				for _, m := range result.Moved {
					position := msg.T("position_first")
					if m.After != "" {
						position = msg.T("position_after", m.After)
					}
					t.Row(m.Slug, position, msg.T("status_moved"))
				}
				if result.Failed != nil {
					t.Row(result.Failed.Slug, "-", msg.T("status_failed"))
					for _, p := range result.Pending {
						t.Row(p, "-", msg.T("status_not_moved"))
					}
				}
			}); err != nil {
				return err
			}
			return failure
		},
	}
	cmd.Flags().StringVar(&category, "category", "", "also move the apps to this category")
	return cmd
}

// iconExtensions are the image types the Portal accepts for icons (it checks the bytes too).
var iconExtensions = []string{".png", ".jpg", ".jpeg", ".webp"}

// iconVersion is the If-Match value the Portal compares before replacing an icon.
func iconVersion(a *portal.AdminApplication) http.Header {
	current := "none"
	if a.IconId != nil {
		current = a.IconId.String()
	}
	return http.Header{"If-Match": {current}}
}

func newIconCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{Use: "icon", Short: "Set or remove an application's icon"}
	set := &cobra.Command{
		Use:   "set <app> <file>",
		Short: "Upload an icon (PNG, JPEG or WebP, not animated; it is fitted into a square)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !contains(iconExtensions, strings.ToLower(filepath.Ext(args[1]))) {
				return &clierr.Error{Exit: clierr.ExitInvalid, Code: "unsupported_media_type", Message: msg.T("bad_icon_type", args[1])}
			}
			data, err := os.ReadFile(args[1])
			if err != nil {
				return clierr.UsageError("%s", err.Error())
			}
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			out := &portal.ApplicationIconSaved{}
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPost, Path: appsPath + "/" + a.Id.String() + "/icon", Body: bytes.NewReader(data), ContentType: "application/octet-stream", Header: iconVersion(a),
			}, out); err != nil {
				return err
			}
			return printDone(f, out, msg.T("label_icon_set"), a.Name)
		},
	}
	var yes bool
	remove := &cobra.Command{
		Use:   "remove <app>",
		Short: "Remove the icon (the directory shows the name's first letter)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			if a.IconId == nil {
				return &clierr.Error{Exit: clierr.ExitNotFound, Code: "no_icon", Message: msg.T("no_icon", a.Name)}
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_icon_remove", a.Name)); err != nil {
				return err
			}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: appsPath + "/" + a.Id.String() + "/icon/remove", Header: iconVersion(a)}, nil); err != nil {
				return err
			}
			return printDone(f, map[string]any{"id": a.Id, "icon": nil}, msg.T("label_icon_removed"), a.Name)
		},
	}
	remove.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.AddCommand(set, remove)
	return cmd
}

func newLinksCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "links",
		Short: "Extra links shown under an application in 我的應用 (docs, admin page, …)",
		Example: `  hsulab app links add grafana --label 文件 --url https://grafana.com/docs
  hsulab app links add grafana --label 管理 --url https://grafana.apps.hsulab.net/admin --role admin
  hsulab app links order grafana 管理 文件
  hsulab app links remove grafana 文件`,
	}
	links := func(ctx context.Context, svc service, a *portal.AdminApplication) ([]portal.ApplicationLink, error) {
		var out []portal.ApplicationLink
		return out, svc.client.Do(ctx, api.Request{Method: http.MethodGet, Path: appsPath + "/" + a.Id.String() + "/links"}, &out)
	}
	findLink := func(all []portal.ApplicationLink, ref string) (*portal.ApplicationLink, error) {
		for i := range all {
			if all[i].Id.String() == ref || all[i].Label == ref {
				return &all[i], nil
			}
		}
		return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_link", ref)}
	}
	printLinks := func(all []portal.ApplicationLink) error {
		printer, err := f.Printer()
		if err != nil {
			return err
		}
		return printer.Print(all, func(t *output.Table) {
			t.Header(msg.T("col_label"), msg.T("col_url"), msg.T("col_roles"), "ID")
			for _, l := range all {
				roles := strings.Join(l.Roles, ",")
				if roles == "" {
					roles = msg.T("same_as_app")
				}
				t.Row(l.Label, l.Url, roles, l.Id.String())
			}
		})
	}
	list := &cobra.Command{
		Use:   "list <app>",
		Short: "List an application's links",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			all, err := links(cmd.Context(), svc, a)
			if err != nil {
				return err
			}
			return printLinks(all)
		},
	}
	var label, url string
	var roles []string
	add := &cobra.Command{
		Use:   "add <app> --label <text> --url <url>",
		Short: "Add a link",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			link := &portal.ApplicationLink{}
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPost, Path: appsPath + "/" + a.Id.String() + "/links",
				Body: map[string]any{"label": label, "url": url, "roles": nonNil(roles)},
			}, link); err != nil {
				return err
			}
			return printLinks([]portal.ApplicationLink{*link})
		},
	}
	add.Flags().StringVar(&label, "label", "", "link text, up to 40 characters (required)")
	add.Flags().StringVar(&url, "url", "", "where it goes (required)")
	add.Flags().StringSliceVar(&roles, "role", nil, "who sees it (repeatable; default: whoever sees the app)")
	_ = add.MarkFlagRequired("label")
	_ = add.MarkFlagRequired("url")

	var newLabel, newURL string
	var newRoles []string
	update := &cobra.Command{
		Use:   "update <app> <link>",
		Short: "Change a link; only the given flags change",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			all, err := links(cmd.Context(), svc, a)
			if err != nil {
				return err
			}
			l, err := findLink(all, args[1])
			if err != nil {
				return err
			}
			patch := map[string]any{}
			if cmd.Flags().Changed("label") {
				patch["label"] = newLabel
			}
			if cmd.Flags().Changed("url") {
				patch["url"] = newURL
			}
			if cmd.Flags().Changed("role") {
				patch["roles"] = nonNil(newRoles)
			}
			if len(patch) == 0 {
				return clierr.UsageError("%s", msg.T("nothing_to_change"))
			}
			updated := &portal.ApplicationLink{}
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPatch, Path: appsPath + "/" + a.Id.String() + "/links/" + l.Id.String(), Body: patch,
			}, updated); err != nil {
				return err
			}
			return printLinks([]portal.ApplicationLink{*updated})
		},
	}
	update.Flags().StringVar(&newLabel, "label", "", "link text")
	update.Flags().StringVar(&newURL, "url", "", "where it goes")
	update.Flags().StringSliceVar(&newRoles, "role", nil, "replace who sees it (empty: whoever sees the app)")

	var yes bool
	remove := &cobra.Command{
		Use:   "remove <app> <link>",
		Short: "Remove a link",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			all, err := links(cmd.Context(), svc, a)
			if err != nil {
				return err
			}
			l, err := findLink(all, args[1])
			if err != nil {
				return err
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_link_remove", l.Label, a.Name)); err != nil {
				return err
			}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: appsPath + "/" + a.Id.String() + "/links/" + l.Id.String() + "/delete"}, nil); err != nil {
				return err
			}
			return printDone(f, map[string]any{"removed": l.Id}, msg.T("label_removed"), l.Label)
		},
	}
	remove.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")

	order := &cobra.Command{
		Use:   "order <app> <link>...",
		Short: "Put the links in this order (links not named keep their place after them)",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, a, err := target(cmd, f, args[0])
			if err != nil {
				return err
			}
			all, err := links(cmd.Context(), svc, a)
			if err != nil {
				return err
			}
			ids := []string{}
			seen := map[string]bool{}
			for _, ref := range args[1:] {
				l, err := findLink(all, ref)
				if err != nil {
					return err
				}
				if !seen[l.Id.String()] {
					ids = append(ids, l.Id.String())
					seen[l.Id.String()] = true
				}
			}
			for _, l := range all {
				if !seen[l.Id.String()] {
					ids = append(ids, l.Id.String())
				}
			}
			var ordered []portal.ApplicationLink
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPut, Path: appsPath + "/" + a.Id.String() + "/links/order", Body: map[string]any{"ids": ids},
			}, &ordered); err != nil {
				return err
			}
			return printLinks(ordered)
		},
	}
	cmd.AddCommand(list, add, update, remove, order)
	return cmd
}

func newTokenCmd(f *cmdutil.Factory) *cobra.Command {
	var admin bool
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Access tokens: let a program open your routes' token-protected paths (shown once)",
		Long: `Personal access tokens act for you on routes whose path rules accept tokens (token or
sso-or-token). The token is shown once. Creating one needs a recent sign-in
(` + "`hsulab auth login --step-up`" + `).

--admin manages every access token instead (administrators): scopes, rate limits and rotation.
Tokens that belong to one route (service tokens) are ` + "`hsulab route tokens`" + `.`,
		Example: `  hsulab app token create --name backup-script --route notebook --expires 720h
  hsulab app token list
  hsulab app token revoke backup-script
  hsulab app token create --admin --name monitor --route grafana --scope gateway,directory --rate-limit 600`,
	}
	cmd.PersistentFlags().BoolVar(&admin, "admin", false, "all access tokens, with scopes and rate limits (administrators)")
	base := func() string {
		if admin {
			return "/api/v1/admin/access-tokens"
		}
		return "/api/v1/me/access-tokens"
	}
	list := func(ctx context.Context, client *api.Client) (*portal.AccessTokenList, error) {
		out := &portal.AccessTokenList{}
		return out, client.Do(ctx, api.Request{Method: http.MethodGet, Path: base()}, out)
	}
	tokenRef := func(cmd *cobra.Command, ref string) (*api.Client, *portal.AccessToken, error) {
		client, err := f.Portal()
		if err != nil {
			return nil, nil, err
		}
		all, err := list(cmd.Context(), client)
		if err != nil {
			return nil, nil, err
		}
		tok, err := route.FindToken(all.Items, ref)
		return client, tok, err
	}
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List access tokens (never the secrets)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.Portal()
			if err != nil {
				return err
			}
			all, err := list(cmd.Context(), client)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(all, func(t *output.Table) { route.TokenTable(t, all.Items) })
		},
	}
	var name, expires string
	var routes, scopes []string
	var rateLimit, directoryRateLimit int
	create := &cobra.Command{
		Use:   "create --name <name> --route <route>...",
		Short: "Create an access token for one or more routes (shown once)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := f.Portal()
			if err != nil {
				return err
			}
			all, err := list(cmd.Context(), client)
			if err != nil {
				return err
			}
			routeIDs := make([]string, 0, len(routes))
			for _, ref := range routes {
				id := ""
				for _, r := range all.Routes {
					if r.Id.String() == ref || r.Hostname == ref || strings.HasPrefix(r.Hostname, ref+".") || r.Name == ref {
						id = r.Id.String()
					}
				}
				if id == "" {
					return &clierr.Error{
						Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_token_route", ref),
						Hint: msg.T("hint_token_routes", ref),
					}
				}
				routeIDs = append(routeIDs, id)
			}
			expiresAt, err := route.ParseExpiry(expires)
			if err != nil {
				return err
			}
			body := map[string]any{"name": name, "routeIds": routeIDs, "expiresAt": expiresAt}
			if admin {
				body["rateLimit"] = nil
				if cmd.Flags().Changed("rate-limit") {
					body["rateLimit"] = rateLimit
				}
				body["scopes"] = upperAll(scopes)
				if cmd.Flags().Changed("directory-rate-limit") {
					body["directoryRateLimit"] = directoryRateLimit
				}
			} else if cmd.Flags().Changed("scope") || cmd.Flags().Changed("rate-limit") || cmd.Flags().Changed("directory-rate-limit") {
				return clierr.UsageError("%s", msg.T("admin_only_flags"))
			}
			created := &portal.CreatedAccessToken{}
			if err := client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: base(), Body: body}, created); err != nil {
				return err
			}
			return route.PrintSecret(f, created)
		},
	}
	create.Flags().StringVar(&name, "name", "", "what the token is for (required)")
	create.Flags().StringSliceVar(&routes, "route", nil, "route it may open: hostname, label or ID (repeatable, required)")
	create.Flags().StringVar(&expires, "expires", "", "lifetime such as 720h, or a date; default never")
	create.Flags().StringSliceVar(&scopes, "scope", []string{"gateway"}, "--admin: gateway and/or directory")
	create.Flags().IntVar(&rateLimit, "rate-limit", 0, "--admin: gateway requests per minute")
	create.Flags().IntVar(&directoryRateLimit, "directory-rate-limit", 0, "--admin: directory API requests per hour")
	_ = create.MarkFlagRequired("name")
	_ = create.MarkFlagRequired("route")

	var newLimit int
	update := &cobra.Command{
		Use:   "update <token> --rate-limit <n>",
		Short: "Change a token's rate limit (--admin; 0 removes it)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !admin {
				return clierr.UsageError("%s", msg.T("admin_only_command"))
			}
			if !cmd.Flags().Changed("rate-limit") {
				return clierr.UsageError("%s", msg.T("nothing_to_change"))
			}
			client, tok, err := tokenRef(cmd, args[0])
			if err != nil {
				return err
			}
			var limit any
			if newLimit > 0 {
				limit = newLimit
			}
			updated := &portal.AccessToken{}
			if err := client.Do(cmd.Context(), api.Request{Method: http.MethodPatch, Path: base() + "/" + tok.Id.String(), Body: map[string]any{"rateLimit": limit}}, updated); err != nil {
				return err
			}
			return printDone(f, updated, msg.T("label_updated"), updated.Name)
		},
	}
	update.Flags().IntVar(&newLimit, "rate-limit", 0, "gateway requests per minute; 0 removes the limit")

	action := func(verb, short string, adminOnly bool) *cobra.Command {
		var yes bool
		c := &cobra.Command{
			Use:   verb + " <token>",
			Short: short,
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if adminOnly && !admin {
					return clierr.UsageError("%s", msg.T("admin_only_command"))
				}
				client, tok, err := tokenRef(cmd, args[0])
				if err != nil {
					return err
				}
				if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_token_"+verb, tok.Name)); err != nil {
					return err
				}
				path := base() + "/" + tok.Id.String() + "/" + verb
				if verb == "rotate" {
					created := &portal.CreatedAccessToken{}
					if err := client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: path}, created); err != nil {
						return err
					}
					return route.PrintSecret(f, created)
				}
				if err := client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: path}, nil); err != nil {
					return err
				}
				return printDone(f, map[string]any{"revoked": tok.Id}, msg.T("label_revoked"), tok.Name)
			},
		}
		c.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
		return c
	}
	cmd.AddCommand(listCmd, create, update,
		action("rotate", "Replace a token's secret (--admin; shown once)", true),
		action("revoke", "Revoke a token immediately", false))
	return cmd
}

func upperAll(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = strings.ToUpper(strings.TrimSpace(v))
	}
	return out
}
