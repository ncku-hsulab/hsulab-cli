package route

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// routeTarget resolves the route argument of a command.
func routeTarget(cmd *cobra.Command, f *cmdutil.Factory, ref string) (service, *portal.AppRoute, error) {
	svc, err := portalService(f)
	if err != nil {
		return service{}, nil, err
	}
	r, err := find(cmd.Context(), svc, ref)
	return svc, r, err
}

func newHistoryCmd(f *cmdutil.Factory) *cobra.Command {
	var limit int
	cmd := &cobra.Command{
		Use:   "history <route>",
		Short: "List a route's saved revisions: who changed what, newest first",
		Long: `List a route's revisions, newest first: when, who (and whether from the web or the CLI) and
which settings changed. Undo a change with ` + "`hsulab route revert <route> --to <revision>`" + `.`,
		Example: `  hsulab route history notebook
  hsulab route history notebook --limit 50 -o json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, r, err := routeTarget(cmd, f, args[0])
			if err != nil {
				return err
			}
			revisions, more, err := svc.history(cmd.Context(), r.Id.String(), limit)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			if more {
				cmdutil.Status(f.IOStreams, "%s", msg.T("older_revisions"))
			}
			return printer.Print(map[string]any{"route": r.Id, "current": r.Revision, "revisions": revisions, "more": more}, func(t *output.Table) {
				t.Header(msg.T("col_revision"), msg.T("col_when"), msg.T("col_who"), msg.T("col_source"), msg.T("col_changed"))
				for _, rev := range revisions {
					who := "-"
					if rev.Actor != nil {
						who = rev.Actor.Name
					}
					number := strconv.Itoa(rev.Revision)
					if rev.Revision == r.Revision {
						number += " *"
					}
					t.Row(number, rev.CreatedAt.Local().Format(time.DateTime), who, strings.ToLower(string(rev.Source)), strings.Join(rev.Changed, ", "))
				}
			})
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 20, "how many revisions to list")
	return cmd
}

// history pages through a route's revisions until limit are collected. more says that older ones exist.
func (s service) history(ctx context.Context, id string, limit int) (out []portal.AppRouteRevision, more bool, err error) {
	var cursor *int
	for len(out) < limit {
		query := url.Values{}
		if cursor != nil {
			query.Set("cursor", strconv.Itoa(*cursor))
		}
		page := &portal.AppRouteHistory{}
		if err := s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: basePath + "/" + id + "/history", Query: query}, page); err != nil {
			return nil, false, err
		}
		out = append(out, page.Revisions...)
		more = page.NextCursor != nil && len(page.Revisions) > 0
		if !more {
			break
		}
		cursor = page.NextCursor
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, more, nil
}

func newRevertCmd(f *cmdutil.Factory) *cobra.Command {
	var to int
	var yes bool
	cmd := &cobra.Command{
		Use:   "revert <route> --to <revision>",
		Short: "Restore a route's settings from an earlier revision (saved as a new revision)",
		Long: `Restore the route's settings as they were at --to. The restore is saved as a new revision, so
it can itself be undone. It fails with exit status 5 when someone changed the route meanwhile.`,
		Example: `  hsulab route history notebook
  hsulab route revert notebook --to 12`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if to <= 0 {
				return clierr.UsageError("%s", msg.T("revert_needs_to"))
			}
			svc, r, err := routeTarget(cmd, f, args[0])
			if err != nil {
				return err
			}
			if to == r.Revision {
				return clierr.UsageError("%s", msg.T("revert_current", to))
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_revert", r.Hostname, to)); err != nil {
				return err
			}
			out := &routeChanged{}
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPost, Path: basePath + "/" + r.Id.String() + "/revert",
				Body: portal.RevertAppRoute{ToRevision: to, ExpectedRevision: r.Revision},
			}, out); err != nil {
				return err
			}
			return printChange(f, out)
		},
	}
	cmd.Flags().IntVar(&to, "to", 0, "revision to restore (see hsulab route history)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

// checkedAccess is the Portal's answer and, for a service on this computer, the host check.
type checkedAccess struct {
	portal.AccessPreview
	HostCheck string    `json:"hostCheck"`
	Warnings  []warning `json:"warnings,omitempty"`
}

func newCheckCmd(f *cmdutil.Factory) *cobra.Command {
	var user, email, path, method string
	var anonymous bool
	cmd := &cobra.Command{
		Use:   "check <route> (--user <id> | --email <address> | --anonymous)",
		Short: "Ask what the gateway decides for a person, path and method, and why",
		Long: `Run the gateway's own rule matcher without sending a request: whether the person (a member by
user ID, an external person by email, or someone not signed in) would be let in to --path with
--method, which rule matched and why. Nothing is changed.

For a service that this computer publishes, it also asks the service itself whether it accepts the
public hostname, and names the setting to change when it does not.`,
		Example: `  hsulab route check notebook --anonymous --path /api/health
  hsulab route check notebook --email ada@example.edu
  hsulab route check notebook --user 5f0c…`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			who := map[string]any{}
			count := 0
			if user != "" {
				who["userId"], count = user, count+1
			}
			if email != "" {
				who["email"], count = email, count+1
			}
			if anonymous {
				who["anonymous"], count = true, count+1
			}
			if count != 1 {
				return clierr.UsageError("%s", msg.T("check_one_subject"))
			}
			svc, r, err := routeTarget(cmd, f, args[0])
			if err != nil {
				return err
			}
			preview := &checkedAccess{}
			if err := svc.client.Do(cmd.Context(), api.Request{
				Method: http.MethodPost, Path: basePath + "/" + r.Id.String() + "/access-preview",
				Body: map[string]any{"who": who, "path": path, "method": strings.ToUpper(method)},
			}, &preview.AccessPreview); err != nil {
				return err
			}
			preview.HostCheck, preview.Warnings = checkRouteHost(cmd.Context(), r)
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(preview, func(t *output.Table) {
				t.Field(msg.T("label_outcome"), strings.ToLower(string(preview.Outcome)))
				t.Field(msg.T("label_requirement"), preview.Requirement)
				if preview.Rule != nil {
					t.Field(msg.T("label_rule"), preview.Rule.Prefix)
				}
				for i, reason := range preview.Reasons {
					t.Field(msg.T("label_reason", i+1), reason)
				}
				warningFields(t, preview.Warnings)
			})
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&user, "user", "", "a member's user ID")
	flags.StringVar(&email, "email", "", "an external person's email address")
	flags.BoolVar(&anonymous, "anonymous", false, "someone who is not signed in")
	flags.StringVar(&path, "path", "/", "request path")
	flags.StringVar(&method, "method", "GET", "request method")
	return cmd
}

func newSignOutAllCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "sign-out-all <route>",
		Short: "End every member's and external person's session on the route (登出所有人)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, r, err := routeTarget(cmd, f, args[0])
			if err != nil {
				return err
			}
			if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_sign_out_all", r.Hostname)); err != nil {
				return err
			}
			out := &portal.RouteSessionsRevoked{}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: basePath + "/" + r.Id.String() + "/sessions/revoke"}, out); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(out, func(t *output.Table) {
				t.Field(msg.T("label_signed_out"), msg.T("signed_out_counts", out.Members, out.Guests))
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func newTokensCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tokens",
		Short: "Service tokens: let a program call a route's token rules (shown once)",
		Long: `Service tokens belong to the route, not to a person: a program presents one where a path rule
is token or sso-or-token (` + "`--rule /api=token`" + `), in Authorization: Bearer or the route's
--token-header. The token is shown once. Creating and rotating need a recent identity
check (` + "`hsulab auth verify`" + `).`,
		Example: `  hsulab route tokens create notebook --name ci --scope gateway --expires 720h
  hsulab route tokens list notebook
  hsulab route tokens rotate notebook ci
  hsulab route tokens revoke notebook ci`,
	}
	list := &cobra.Command{
		Use:   "list <route>",
		Short: "List the route's service tokens",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, r, err := routeTarget(cmd, f, args[0])
			if err != nil {
				return err
			}
			tokens, err := svc.serviceTokens(cmd.Context(), r)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(tokens, func(t *output.Table) { TokenTable(t, tokens.Items) })
		},
	}
	var name, expires string
	var scopes []string
	var rateLimit, directoryRateLimit int
	create := &cobra.Command{
		Use:   "create <route> --name <name>",
		Short: "Create a service token (shown once)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, r, err := routeTarget(cmd, f, args[0])
			if err != nil {
				return err
			}
			body := map[string]any{"name": name, "scopes": upperAll(scopes)}
			expiresAt, err := ParseExpiry(expires)
			if err != nil {
				return err
			}
			body["expiresAt"] = expiresAt
			if cmd.Flags().Changed("rate-limit") {
				body["rateLimit"] = rateLimit
			}
			if cmd.Flags().Changed("directory-rate-limit") {
				body["directoryRateLimit"] = directoryRateLimit
			}
			created := &portal.CreatedAccessToken{}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: basePath + "/" + r.Id.String() + "/service-tokens", Body: body}, created); err != nil {
				return err
			}
			return PrintSecret(f, created)
		},
	}
	create.Flags().StringVar(&name, "name", "", "what the token is for (required)")
	create.Flags().StringSliceVar(&scopes, "scope", []string{"gateway"}, "gateway (call the route) and/or directory (read the app directory API)")
	create.Flags().StringVar(&expires, "expires", "", "lifetime such as 720h, or a date (RFC 3339); default never")
	create.Flags().IntVar(&rateLimit, "rate-limit", 0, "gateway requests per minute (default: the Portal's)")
	create.Flags().IntVar(&directoryRateLimit, "directory-rate-limit", 0, "directory API requests per hour (default: the Portal's)")
	_ = create.MarkFlagRequired("name")

	tokenAction := func(action, short string) *cobra.Command {
		var yes bool
		c := &cobra.Command{
			Use:   action + " <route> <token>",
			Short: short,
			Args:  cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				svc, r, err := routeTarget(cmd, f, args[0])
				if err != nil {
					return err
				}
				tokens, err := svc.serviceTokens(cmd.Context(), r)
				if err != nil {
					return err
				}
				token, err := FindToken(tokens.Items, args[1])
				if err != nil {
					return err
				}
				if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_token_"+action, token.Name, r.Hostname)); err != nil {
					return err
				}
				path := basePath + "/" + r.Id.String() + "/service-tokens/" + token.Id.String() + "/" + action
				if action == "rotate" {
					created := &portal.CreatedAccessToken{}
					if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: path}, created); err != nil {
						return err
					}
					return PrintSecret(f, created)
				}
				if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: path}, nil); err != nil {
					return err
				}
				printer, err := f.Printer()
				if err != nil {
					return err
				}
				return printer.Print(map[string]any{"revoked": token.Id}, func(t *output.Table) { t.Field(msg.T("label_revoked"), token.Name) })
			},
		}
		c.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
		return c
	}
	cmd.AddCommand(list, create,
		tokenAction("rotate", "Replace a token's secret (the old one keeps working briefly; shown once)"),
		tokenAction("revoke", "Revoke a token immediately"))
	return cmd
}

func (s service) serviceTokens(ctx context.Context, r *portal.AppRoute) (*portal.RouteServiceTokens, error) {
	out := &portal.RouteServiceTokens{}
	return out, s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: basePath + "/" + r.Id.String() + "/service-tokens"}, out)
}

func upperAll(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = strings.ToUpper(strings.TrimSpace(v))
	}
	return out
}

// ParseExpiry turns --expires (a duration such as 720h, or an RFC 3339 date) into expiresAt;
// empty means the token never expires.
func ParseExpiry(value string) (*string, error) {
	if value == "" || value == "never" {
		return nil, nil
	}
	if d, err := time.ParseDuration(value); err == nil && d > 0 {
		at := time.Now().Add(d).UTC().Format(time.RFC3339)
		return &at, nil
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if at, err := time.Parse(layout, value); err == nil {
			s := at.UTC().Format(time.RFC3339)
			return &s, nil
		}
	}
	return nil, clierr.UsageError("%s", msg.T("bad_expires", value))
}

// FindToken finds an access or service token by ID, name or prefix.
func FindToken(tokens []portal.AccessToken, ref string) (*portal.AccessToken, error) {
	for i := range tokens {
		t := &tokens[i]
		if t.RevokedAt == nil && (t.Id.String() == ref || t.Name == ref || t.Prefix == ref) {
			return t, nil
		}
	}
	return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_token", ref)}
}

// TokenTable prints access or service tokens.
func TokenTable(t *output.Table, tokens []portal.AccessToken) {
	t.Header(msg.T("col_name"), msg.T("col_prefix"), msg.T("col_scopes"), msg.T("col_routes"), msg.T("col_expires"), msg.T("col_last_used"), "ID")
	for _, tok := range tokens {
		if tok.RevokedAt != nil {
			continue
		}
		scopes := make([]string, len(tok.Scopes))
		for i, s := range tok.Scopes {
			scopes[i] = strings.ToLower(string(s))
		}
		routes := make([]string, len(tok.Routes))
		for i, r := range tok.Routes {
			routes[i] = r.Hostname
		}
		t.Row(tok.Name, tok.Prefix, strings.Join(scopes, ","), strings.Join(routes, ","), when(tok.ExpiresAt, msg.T("never")), when(tok.LastUsedAt, "-"), tok.Id.String())
	}
}

// PrintSecret prints a newly created or rotated token; the secret is shown only this once.
func PrintSecret(f *cmdutil.Factory, created *portal.CreatedAccessToken) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(created, func(t *output.Table) {
		t.Field(msg.T("label_name"), created.Item.Name)
		t.Field(msg.T("label_token"), created.Token)
		t.Field(msg.T("label_note"), msg.T("token_shown_once"))
		t.Field(msg.T("label_expires"), when(created.Item.ExpiresAt, msg.T("never")))
	})
}

func newExternalsSettingsCmd(f *cmdutil.Factory) *cobra.Command {
	var requestAccess bool
	var nameMode, welcome, contact string
	var maxSession, defaultSession time.Duration
	var grantDays int
	cmd := &cobra.Command{
		Use:   "settings <route>",
		Short: "Change the sign-in page for external people: requests, stay length, name, welcome text",
		Long: `Change how external people sign in to the route; only the given flags change. A stay lasts at
most 30 days (--max-session); --default-session 0 asks each person.`,
		Example: `  hsulab route externals settings notebook --request-access --contact lab@example.edu
  hsulab route externals settings notebook --max-session 168h --name required
  hsulab route externals settings notebook --welcome "" --grant-days 0`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, r, err := routeTarget(cmd, f, args[0])
			if err != nil {
				return err
			}
			current, err := svc.externals(cmd.Context(), r)
			if err != nil {
				return err
			}
			s := current.Settings
			body := map[string]any{
				"requestAccess": s.RequestAccess, "maxSessionSeconds": s.MaxSessionSeconds,
				"defaultSessionSeconds": s.DefaultSessionSeconds, "nameMode": s.NameMode,
				"welcomeText": s.WelcomeText, "contactEmail": s.ContactEmail, "defaultGrantDays": s.DefaultGrantDays,
			}
			changed := cmd.Flags().Changed
			n := 0
			if changed("request-access") {
				body["requestAccess"], n = requestAccess, n+1
			}
			if changed("max-session") {
				body["maxSessionSeconds"], n = int(maxSession.Seconds()), n+1
			}
			if changed("default-session") {
				body["defaultSessionSeconds"], n = int(defaultSession.Seconds()), n+1
			}
			if changed("name") {
				mode := strings.ToUpper(nameMode)
				if mode != "OFF" && mode != "OPTIONAL" && mode != "REQUIRED" {
					return clierr.UsageError("%s", msg.T("bad_name_mode"))
				}
				body["nameMode"], n = mode, n+1
			}
			if changed("welcome") {
				body["welcomeText"], n = nullable(welcome), n+1
			}
			if changed("contact") {
				body["contactEmail"], n = nullable(contact), n+1
			}
			if changed("grant-days") {
				if grantDays <= 0 {
					body["defaultGrantDays"] = nil
				} else {
					body["defaultGrantDays"] = grantDays
				}
				n++
			}
			if n == 0 {
				return clierr.UsageError("%s", msg.T("nothing_to_change"))
			}
			out := &portal.RouteExternals{}
			if err := svc.client.Do(cmd.Context(), api.Request{Method: http.MethodPut, Path: basePath + "/" + r.Id.String() + "/externals", Body: body}, out); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(out.Settings, func(t *output.Table) {
				st := out.Settings
				t.Field(msg.T("label_request_access"), strconv.FormatBool(st.RequestAccess))
				t.Field(msg.T("label_max_session"), (time.Duration(st.MaxSessionSeconds) * time.Second).String())
				t.Field(msg.T("label_default_session"), (time.Duration(st.DefaultSessionSeconds) * time.Second).String())
				t.Field(msg.T("label_name_mode"), strings.ToLower(string(st.NameMode)))
				if st.WelcomeText != nil {
					t.Field(msg.T("label_welcome"), *st.WelcomeText)
				}
				if st.ContactEmail != nil {
					t.Field(msg.T("label_contact"), string(*st.ContactEmail))
				}
				if st.DefaultGrantDays != nil {
					t.Field(msg.T("label_grant_days"), strconv.Itoa(*st.DefaultGrantDays))
				}
			})
		},
	}
	flags := cmd.Flags()
	flags.BoolVar(&requestAccess, "request-access", false, "let people not on the list ask for access")
	flags.DurationVar(&maxSession, "max-session", 0, "longest stay after signing in, 1h to 720h")
	flags.DurationVar(&defaultSession, "default-session", 0, "stay offered by default (0: the person picks)")
	flags.StringVar(&nameMode, "name", "", "ask for a name: off, optional or required")
	flags.StringVar(&welcome, "welcome", "", "text on the sign-in page; empty removes it")
	flags.StringVar(&contact, "contact", "", "contact email on the sign-in page; empty removes it")
	flags.IntVar(&grantDays, "grant-days", 0, "how long approved access lasts by default, in days; 0 means no end")
	return cmd
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// networkDeletion lists the routes that lose their upstream network if it is withdrawn.
func (s service) networkDeletion(ctx context.Context, id string) (*portal.UpstreamNetworkDeletion, error) {
	out := &portal.UpstreamNetworkDeletion{}
	return out, s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: basePath + "/networks/" + id + "/deletion"}, out)
}
