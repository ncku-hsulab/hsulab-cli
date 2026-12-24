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

// External people (Gateway v2): who outside the lab may sign in to a route by email, the guest
// list, and requests for access. The route's owner manages them; administrators manage any.

type guestList struct {
	Items []portal.RouteGuest `json:"items"`
}

type requestList struct {
	Items []portal.RouteAccessRequest `json:"items"`
}

// guestsAdded is the Portal's answer to adding guests: each address lands in one list.
type guestsAdded struct {
	Added    []string `json:"added"`
	Existing []string `json:"existing"`
	Invalid  []string `json:"invalid"`
	Members  []string `json:"members"`
}

func routePath(r *portal.AppRoute, rest string) string {
	return basePath + "/" + r.Id.String() + rest
}

func (s service) externals(ctx context.Context, r *portal.AppRoute) (*portal.RouteExternals, error) {
	out := &portal.RouteExternals{}
	return out, s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: routePath(r, "/externals")}, out)
}

func (s service) addPattern(ctx context.Context, r *portal.AppRoute, effect, pattern string) (*portal.RouteExternals, error) {
	out := &portal.RouteExternals{}
	return out, s.client.Do(ctx, api.Request{
		Method: http.MethodPost, Path: routePath(r, "/externals/patterns"),
		Body: map[string]string{"effect": effect, "pattern": pattern},
	}, out)
}

func (s service) removePattern(ctx context.Context, r *portal.AppRoute, id string) error {
	return s.client.Do(ctx, api.Request{Method: http.MethodPost, Path: routePath(r, "/externals/patterns/"+id+"/delete")}, nil)
}

func (s service) guests(ctx context.Context, r *portal.AppRoute, status string) ([]portal.RouteGuest, error) {
	out := &guestList{}
	path := routePath(r, "/guests")
	if status != "" {
		path += "?status=" + url.QueryEscape(status)
	}
	return out.Items, s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: path}, out)
}

func (s service) addGuests(ctx context.Context, r *portal.AppRoute, input portal.AddRouteGuests) (*guestsAdded, error) {
	out := &guestsAdded{}
	return out, s.client.Do(ctx, api.Request{Method: http.MethodPost, Path: routePath(r, "/guests"), Body: input}, out)
}

func (s service) guestAction(ctx context.Context, r *portal.AppRoute, g *portal.RouteGuest, action string) error {
	return s.client.Do(ctx, api.Request{Method: http.MethodPost, Path: routePath(r, "/guests/"+g.Id.String()+"/"+action)}, nil)
}

func (s service) updateGuest(ctx context.Context, r *portal.AppRoute, g *portal.RouteGuest, patch map[string]any) error {
	return s.client.Do(ctx, api.Request{Method: http.MethodPatch, Path: routePath(r, "/guests/"+g.Id.String()), Body: patch}, nil)
}

func (s service) requests(ctx context.Context, r *portal.AppRoute) ([]portal.RouteAccessRequest, error) {
	out := &requestList{}
	return out.Items, s.client.Do(ctx, api.Request{Method: http.MethodGet, Path: routePath(r, "/access-requests")}, out)
}

func (s service) decide(ctx context.Context, r *portal.AppRoute, req *portal.RouteAccessRequest, action string, body any) error {
	return s.client.Do(ctx, api.Request{Method: http.MethodPost, Path: routePath(r, "/access-requests/"+req.Id.String()+"/"+action), Body: body}, nil)
}

// parseExpiry reads --expires: a duration from now (30d, 12h, 2w), a date (2026-12-31, the end of
// that day here) or never. The second result is false for never.
func parseExpiry(value string, now time.Time) (time.Time, bool, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "never" || value == "none" {
		return time.Time{}, false, nil
	}
	if day, err := time.ParseInLocation("2006-01-02", value, now.Location()); err == nil {
		end := day.AddDate(0, 0, 1).Add(-time.Second)
		if !end.After(now) {
			return time.Time{}, false, clierr.UsageError("%s", msg.T("expiry_past", value))
		}
		return end, true, nil
	}
	if at, err := time.Parse(time.RFC3339, value); err == nil {
		if !at.After(now) {
			return time.Time{}, false, clierr.UsageError("%s", msg.T("expiry_past", value))
		}
		return at, true, nil
	}
	unit := map[byte]time.Duration{'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}
	if n := len(value); n > 1 {
		if per, ok := unit[value[n-1]]; ok {
			if count, err := strconv.Atoi(value[:n-1]); err == nil && count > 0 && count <= 3650 {
				return now.Add(time.Duration(count) * per), true, nil
			}
		}
	}
	return time.Time{}, false, clierr.UsageError("%s", msg.T("bad_expiry", value))
}

// findGuest resolves a guest by ID or email.
func findGuest(guests []portal.RouteGuest, ref string) (*portal.RouteGuest, error) {
	ref = strings.ToLower(strings.TrimSpace(ref))
	for i := range guests {
		if guests[i].Id.String() == ref || strings.ToLower(guests[i].Email) == ref {
			return &guests[i], nil
		}
	}
	return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_guest", ref), Hint: msg.T("hint_guest_list")}
}

func findRequest(requests []portal.RouteAccessRequest, ref string) (*portal.RouteAccessRequest, error) {
	ref = strings.ToLower(strings.TrimSpace(ref))
	for i := range requests {
		if requests[i].Id.String() == ref || strings.ToLower(requests[i].Email) == ref {
			return &requests[i], nil
		}
	}
	return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_request", ref), Hint: msg.T("hint_request_list")}
}

func when(t *time.Time, none string) string {
	if t == nil {
		return none
	}
	return t.Local().Format("2006-01-02 15:04")
}

func guestStatus(g portal.RouteGuest) string {
	return msg.T("guest_" + strings.ToLower(string(g.Status)))
}

// guestTarget is what each guest subcommand needs: the service, the route and its guest list.
func guestTarget(cmd *cobra.Command, f *cmdutil.Factory, routeRef string) (service, *portal.AppRoute, []portal.RouteGuest, error) {
	svc, err := portalService(f)
	if err != nil {
		return service{}, nil, nil, err
	}
	r, err := find(cmd.Context(), svc, routeRef)
	if err != nil {
		return service{}, nil, nil, err
	}
	guests, err := svc.guests(cmd.Context(), r, "all")
	return svc, r, guests, err
}

func newGuestsCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "guests",
		Short: "List, add or remove the external people admitted to a route",
		Long: `The guest list of a route that lets external people in (--access external or --externals):
everyone admitted by invitation, approval or by hand. Guests sign in with a code sent to their
email; an address that matches an allow rule (` + "`hsulab route externals`" + `) may sign in without being listed.`,
		Example: `  hsulab route guests list notebook
  hsulab route guests add notebook ada@example.edu --expires 30d --invite
  hsulab route guests revoke notebook ada@example.edu`,
	}
	var status string
	list := &cobra.Command{
		Use:   "list <route>",
		Short: "List a route's guests",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			r, err := find(cmd.Context(), svc, args[0])
			if err != nil {
				return err
			}
			guests, err := svc.guests(cmd.Context(), r, status)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"guests": guests}, func(t *output.Table) {
				t.Header(msg.T("col_email"), msg.T("col_name"), msg.T("col_status"), msg.T("col_expires"), msg.T("col_last_sign_in"), msg.T("col_devices"))
				for _, g := range guests {
					name := ""
					if g.Name != nil {
						name = *g.Name
					}
					t.Row(g.Email, name, guestStatus(g), when(g.ExpiresAt, msg.T("never")), when(g.LastSignInAt, "—"), strconv.Itoa(g.Sessions))
				}
			})
		},
	}
	list.Flags().StringVar(&status, "status", "all", "all, active, expiring, expired or revoked")
	_ = list.RegisterFlagCompletionFunc("status", cobra.FixedCompletions([]string{"all", "active", "expiring", "expired", "revoked"}, cobra.ShellCompDirectiveNoFileComp))

	var expires, note string
	var invite bool
	add := &cobra.Command{
		Use:   "add <route> <email>...",
		Short: "Add people to the guest list (--invite also emails them the app's address)",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, err := portalService(f)
			if err != nil {
				return err
			}
			r, err := find(cmd.Context(), svc, args[0])
			if err != nil {
				return err
			}
			input := portal.AddRouteGuests{Emails: args[1:], Notify: invite}
			if expires != "" {
				at, set, err := parseExpiry(expires, time.Now())
				if err != nil {
					return err
				}
				if set {
					input.ExpiresAt = &at
				}
			}
			if note != "" {
				input.Note = &note
			}
			result, err := svc.addGuests(cmd.Context(), r, input)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(result, func(t *output.Table) {
				label := msg.T("label_added")
				if invite {
					label = msg.T("label_invited")
				}
				for _, line := range []struct {
					label  string
					emails []string
				}{
					{label, result.Added},
					{msg.T("label_already_listed"), result.Existing},
					{msg.T("label_members"), result.Members},
					{msg.T("label_invalid"), result.Invalid},
				} {
					if len(line.emails) > 0 {
						t.Field(line.label, strings.Join(line.emails, ", "))
					}
				}
			})
		},
	}
	add.Flags().StringVar(&expires, "expires", "", "when access ends: 30d, 12h, 2w, a date (2026-12-31) or never (default: the route's setting)")
	add.Flags().StringVar(&note, "note", "", "note for the route's managers")
	add.Flags().BoolVar(&invite, "invite", false, "email them the app's address")

	var updateExpires string
	update := &cobra.Command{
		Use:   "update <route> <email|id>",
		Short: "Change when a guest's access ends",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if updateExpires == "" {
				return clierr.UsageError("%s", msg.T("nothing_to_change"))
			}
			svc, r, guests, err := guestTarget(cmd, f, args[0])
			if err != nil {
				return err
			}
			g, err := findGuest(guests, args[1])
			if err != nil {
				return err
			}
			at, set, err := parseExpiry(updateExpires, time.Now())
			if err != nil {
				return err
			}
			patch := map[string]any{"expiresAt": nil}
			if set {
				patch["expiresAt"] = at.UTC().Format(time.RFC3339)
			}
			if err := svc.updateGuest(cmd.Context(), r, g, patch); err != nil {
				return err
			}
			ends := msg.T("never")
			if set {
				ends = when(&at, "")
			}
			return printDone(f, g, msg.T("label_expires"), ends)
		},
	}
	update.Flags().StringVar(&updateExpires, "expires", "", "30d, 12h, 2w, a date (2026-12-31) or never")

	cmd.AddCommand(list, add, update,
		guestActionCmd(f, "revoke", "revoke", "End a guest's access and sign them out everywhere", true),
		guestActionCmd(f, "restore", "restore", "Give a revoked guest access again", false),
		guestActionCmd(f, "sign-out", "sessions/revoke", "Sign a guest out on every device; they can sign in again", false),
		guestActionCmd(f, "remove", "delete", "Remove a guest from the list and sign them out", true))
	return cmd
}

func printDone(f *cmdutil.Factory, g *portal.RouteGuest, label, value string) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(map[string]any{"guest": g.Email, "id": g.Id}, func(t *output.Table) { t.Field(label, value) })
}

func guestActionCmd(f *cmdutil.Factory, use, action, short string, confirm bool) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   use + " <route> <email|id>",
		Short: short,
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, r, guests, err := guestTarget(cmd, f, args[0])
			if err != nil {
				return err
			}
			g, err := findGuest(guests, args[1])
			if err != nil {
				return err
			}
			if confirm {
				if err := cmdutil.Confirm(f.IOStreams, yes, msg.T("confirm_guest_"+use, g.Email, r.Name)); err != nil {
					return err
				}
			}
			if err := svc.guestAction(cmd.Context(), r, g, action); err != nil {
				return err
			}
			return printDone(f, g, msg.T("label_guest_"+strings.ReplaceAll(use, "-", "_")), g.Email)
		},
	}
	if confirm {
		cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	}
	return cmd
}

func newRequestsCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "requests",
		Short: "Approve or decline external people asking for access to a route",
		Example: `  hsulab route requests list notebook
  hsulab route requests approve notebook ada@example.edu --expires 30d
  hsulab route requests decline notebook ada@example.edu`,
	}
	target := func(cmd *cobra.Command, routeRef string) (service, *portal.AppRoute, []portal.RouteAccessRequest, error) {
		svc, err := portalService(f)
		if err != nil {
			return service{}, nil, nil, err
		}
		r, err := find(cmd.Context(), svc, routeRef)
		if err != nil {
			return service{}, nil, nil, err
		}
		requests, err := svc.requests(cmd.Context(), r)
		return svc, r, requests, err
	}
	list := &cobra.Command{
		Use:   "list <route>",
		Short: "List pending requests",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, _, requests, err := target(cmd, args[0])
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"requests": requests}, func(t *output.Table) {
				t.Header(msg.T("col_email"), msg.T("col_name"), msg.T("col_message"), msg.T("col_asked"))
				for _, req := range requests {
					name, message := "", ""
					if req.Name != nil {
						name = *req.Name
					}
					if req.Message != nil {
						message = *req.Message
					}
					t.Row(req.Email, name, message, req.CreatedAt.Local().Format("2006-01-02 15:04"))
				}
			})
		},
	}
	var expires string
	approve := &cobra.Command{
		Use:   "approve <route> <email|id>",
		Short: "Add the person to the guest list and email them the app's address",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, r, requests, err := target(cmd, args[0])
			if err != nil {
				return err
			}
			req, err := findRequest(requests, args[1])
			if err != nil {
				return err
			}
			body := map[string]any{}
			if expires != "" {
				at, set, err := parseExpiry(expires, time.Now())
				if err != nil {
					return err
				}
				body["expiresAt"] = nil
				if set {
					body["expiresAt"] = at.UTC().Format(time.RFC3339)
				}
			}
			if err := svc.decide(cmd.Context(), r, req, "approve", body); err != nil {
				return err
			}
			return printDecision(f, req, msg.T("label_approved_guest"))
		},
	}
	approve.Flags().StringVar(&expires, "expires", "", "when access ends: 30d, 12h, 2w, a date (2026-12-31) or never (default: the route's setting)")
	decline := &cobra.Command{
		Use:   "decline <route> <email|id>",
		Short: "Decline a request; the person is not told why",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, r, requests, err := target(cmd, args[0])
			if err != nil {
				return err
			}
			req, err := findRequest(requests, args[1])
			if err != nil {
				return err
			}
			if err := svc.decide(cmd.Context(), r, req, "decline", map[string]any{}); err != nil {
				return err
			}
			return printDecision(f, req, msg.T("label_declined"))
		},
	}
	cmd.AddCommand(list, approve, decline)
	return cmd
}

func printDecision(f *cmdutil.Factory, req *portal.RouteAccessRequest, label string) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(map[string]any{"request": req.Id, "email": req.Email}, func(t *output.Table) { t.Field(label, req.Email) })
}

func newExternalsCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "externals",
		Short: "See or change which email addresses may sign in to a route as external people",
		Long: `Allow and deny rules for external people: *@example.edu, *@*.example.edu or one address. A
deny rule wins over an allow rule; *@* and single-label domains are refused. People on the
guest list (` + "`hsulab route guests`" + `) may sign in whatever the rules say.
The sign-in page, stay length and access requests: ` + "`hsulab route externals settings`" + `.`,
		Example: `  hsulab route externals show notebook
  hsulab route externals allow notebook '*@ncku.edu.tw'
  hsulab route externals deny notebook 'intern@ncku.edu.tw'
  hsulab route externals remove notebook 'intern@ncku.edu.tw'`,
	}
	target := func(cmd *cobra.Command, routeRef string) (service, *portal.AppRoute, error) {
		svc, err := portalService(f)
		if err != nil {
			return service{}, nil, err
		}
		r, err := find(cmd.Context(), svc, routeRef)
		return svc, r, err
	}
	printExternals := func(r *portal.AppRoute, ext *portal.RouteExternals) error {
		printer, err := f.Printer()
		if err != nil {
			return err
		}
		return printer.Print(map[string]any{"accessPolicy": r.AccessPolicy, "externals": ext}, func(t *output.Table) {
			state := msg.T("externals_off")
			if r.AccessPolicy.Externals.Enabled {
				state = msg.T("externals_on")
			}
			t.Field(msg.T("label_externals"), state)
			t.Field(msg.T("label_guests"), msg.T("guest_counts", ext.Counts.Guests, ext.Counts.SignedIn, ext.Counts.Pending))
			for _, p := range ext.Patterns {
				label := msg.T("label_allow")
				if p.Effect == portal.ExternalPatternEffectDENY {
					label = msg.T("label_deny")
				}
				t.Field(label, p.Pattern)
			}
		})
	}
	show := &cobra.Command{
		Use:   "show <route>",
		Short: "Show whether external people may sign in, the rules and the guest counts",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, r, err := target(cmd, args[0])
			if err != nil {
				return err
			}
			ext, err := svc.externals(cmd.Context(), r)
			if err != nil {
				return err
			}
			return printExternals(r, ext)
		},
	}
	rule := func(use, effect, short string) *cobra.Command {
		return &cobra.Command{
			Use:   use + " <route> <pattern>",
			Short: short,
			Args:  cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				svc, r, err := target(cmd, args[0])
				if err != nil {
					return err
				}
				ext, err := svc.addPattern(cmd.Context(), r, effect, args[1])
				if err != nil {
					return err
				}
				return printExternals(r, ext)
			},
		}
	}
	remove := &cobra.Command{
		Use:   "remove <route> <pattern|id>",
		Short: "Remove an allow or deny rule",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			svc, r, err := target(cmd, args[0])
			if err != nil {
				return err
			}
			ext, err := svc.externals(cmd.Context(), r)
			if err != nil {
				return err
			}
			ref := strings.ToLower(strings.TrimSpace(args[1]))
			for _, p := range ext.Patterns {
				if p.Id.String() == ref || strings.ToLower(p.Pattern) == ref {
					if err := svc.removePattern(cmd.Context(), r, p.Id.String()); err != nil {
						return err
					}
					after, err := svc.externals(cmd.Context(), r)
					if err != nil {
						return err
					}
					return printExternals(r, after)
				}
			}
			return &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_pattern", args[1]), Hint: msg.T("hint_pattern_list")}
		},
	}
	cmd.AddCommand(show,
		rule("allow", "ALLOW", "Let addresses that match sign in"),
		rule("deny", "DENY", "Keep addresses that match out, even if an allow rule matches"),
		remove, newExternalsSettingsCmd(f))
	return cmd
}
