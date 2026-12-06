// Package tokencmd implements `hsulab token`: personal API 權杖 (hsp_…) for scripts and CI. A token carries
// scopes and an end date (at most a year); the Portal reminds its owner seven days before it ends. Managing
// tokens needs the signed-in session: a token cannot list, create or revoke tokens.
package tokencmd

import (
	"context"
	"fmt"
	"net/http"
	"slices"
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

const (
	mePath    = "/api/v1/me/api-tokens"
	adminPath = "/api/v1/admin/api-tokens"
)

// NewCmd returns `hsulab token`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Manage your API tokens (API 權杖) for scripts and CI",
		Long: `An API 權杖 lets a script or CI call the Portal API as you, without signing in: set it in
HSULAB_TOKEN and the CLI sends it instead of your sign-in.

Each token has scopes (what it may do) and an end date, at most a year away; the Portal reminds
you seven days before it ends. The secret is shown once, when it is created or rotated. Tokens
never get administrator rights, and automation accounts can't have them.

Managing tokens needs your signed-in session (hsulab auth login), and creating or rotating one
needs a recent identity check (hsulab auth verify).`,
		Example: `  hsulab token scopes
  hsulab token create --name ci-deploy --scope apps:read --scope apps:write --expires 90d
  HSULAB_TOKEN=hsp_… hsulab app list
  hsulab token list
  hsulab token rotate ci-deploy
  hsulab token revoke-previous ci-deploy
  hsulab token revoke ci-deploy`,
	}
	cmd.AddCommand(newListCmd(f), newScopesCmd(f), newCreateCmd(f), newRotateCmd(f), newRevokePreviousCmd(f), newRevokeCmd(f))
	return cmd
}

// client is the Portal client for token management, which only the signed-in session may do.
func client(f *cmdutil.Factory) (*api.Client, error) {
	if cmdutil.UsingEnvToken() {
		return nil, cmdutil.SessionRequired(msg.T("what_manage"))
	}
	return f.Portal()
}

func fetch(ctx context.Context, c *api.Client, all bool) (*portal.ApiTokenList, error) {
	path := mePath
	if all {
		path = adminPath
	}
	out := &portal.ApiTokenList{}
	return out, c.Do(ctx, api.Request{Method: http.MethodGet, Path: path}, out)
}

// state is a token's state at now: 有效, 換新中 (the previous secret still works), 已過期 or 已撤銷.
func state(t portal.ApiToken, now time.Time) string {
	switch {
	case t.RevokedAt != nil:
		return msg.T("state_revoked")
	case !t.ExpiresAt.After(now):
		return msg.T("state_expired")
	case t.PreviousValidUntil != nil && t.PreviousValidUntil.After(now):
		return msg.T("state_rotating")
	case t.ExpiresAt.Sub(now) <= 7*24*time.Hour:
		return msg.T("state_ending_soon")
	}
	return msg.T("state_active")
}

func scopesText(scopes []portal.ApiTokenScopes) string {
	parts := make([]string, len(scopes))
	for i, s := range scopes {
		parts[i] = string(s)
	}
	return strings.Join(parts, ", ")
}

func when(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func newListCmd(f *cmdutil.Factory) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List your API tokens, active and ended",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := client(f)
			if err != nil {
				return err
			}
			list, err := fetch(cmd.Context(), c, all)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			now := f.Now()
			return printer.Print(list.Items, func(t *output.Table) {
				headers := []string{msg.T("col_name"), msg.T("col_prefix"), msg.T("col_scopes"), msg.T("col_expires"), msg.T("col_last_used"), msg.T("col_state")}
				if all {
					headers = append(headers, msg.T("col_owner"))
				}
				t.Header(append(headers, "ID")...)
				for _, tok := range list.Items {
					row := []string{tok.Name, tok.Prefix + "…", scopesText(tok.Scopes), tok.ExpiresAt.Local().Format("2006-01-02"), when(tok.LastUsedAt), state(tok, now)}
					if all {
						row = append(row, tok.Owner.Username)
					}
					t.Row(append(row, tok.Id.String())...)
				}
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "administrators: everyone's tokens (active, and ended in the last 30 days)")
	return cmd
}

func newScopesCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "scopes",
		Short: "List the scopes a token can have",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := client(f)
			if err != nil {
				return err
			}
			list, err := fetch(cmd.Context(), c, false)
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(list.Scopes, func(t *output.Table) {
				t.Header(msg.T("col_scope"), msg.T("col_name"), msg.T("col_detail"))
				for _, s := range list.Scopes {
					t.Row(string(s.Scope), s.Label, s.Detail)
				}
			})
		},
	}
}

// parseDays reads --expires: a number of days (90 or 90d), weeks (12w) or years (1y).
func parseDays(value string) (int, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	unit := 1
	switch {
	case strings.HasSuffix(v, "d"):
		v = strings.TrimSuffix(v, "d")
	case strings.HasSuffix(v, "w"):
		v, unit = strings.TrimSuffix(v, "w"), 7
	case strings.HasSuffix(v, "y"):
		v, unit = strings.TrimSuffix(v, "y"), 365
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, clierr.UsageError("%s", msg.T("bad_expires", value))
	}
	return n * unit, nil
}

func newCreateCmd(f *cmdutil.Factory) *cobra.Command {
	var (
		name    string
		scopes  []string
		expires string
	)
	cmd := &cobra.Command{
		Use:   "create --name <name> --scope <scope>… [--expires 90d]",
		Short: "Create an API token; the secret is shown once",
		Long: `Create an API token for a script or CI. Give it a name you will recognize, only the scopes it needs
(hsulab token scopes lists them) and an end date: --expires takes days (90 or 90d), weeks (12w)
or 1y, at most a year; the Portal's default is used when it is left out.

The secret is printed once, on standard output. Store it in your CI's secret store right away;
it can't be shown again (rotate the token to get a new one). Needs a recent identity check:
run hsulab auth verify first if the Portal asks for one.`,
		Example: `  hsulab token create --name ci-deploy --scope apps:read --scope apps:write --expires 90d
  hsulab token create --name status-bot --scope status:read --expires 1y -o json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(name) == "" {
				return clierr.UsageError("%s", msg.T("need_name"))
			}
			if len(scopes) == 0 {
				return &clierr.Error{Exit: clierr.ExitUsage, Code: "usage", Message: msg.T("need_scope"), Hint: msg.T("hint_scopes")}
			}
			c, err := client(f)
			if err != nil {
				return err
			}
			list, err := fetch(cmd.Context(), c, false)
			if err != nil {
				return err
			}
			known := make([]string, 0, len(list.Scopes))
			for _, s := range list.Scopes {
				known = append(known, string(s.Scope))
			}
			input := portal.NewApiToken{Name: strings.TrimSpace(name), ExpiresInDays: list.DefaultDays}
			for _, s := range scopes {
				s = strings.TrimSpace(s)
				if !slices.Contains(known, s) {
					return &clierr.Error{Exit: clierr.ExitUsage, Code: "usage", Message: msg.T("bad_scope", s), Hint: msg.T("hint_scopes")}
				}
				if !slices.Contains(input.Scopes, portal.NewApiTokenScopes(s)) {
					input.Scopes = append(input.Scopes, portal.NewApiTokenScopes(s))
				}
			}
			if cmd.Flags().Changed("expires") {
				if input.ExpiresInDays, err = parseDays(expires); err != nil {
					return err
				}
			}
			if input.ExpiresInDays > list.MaxDays {
				return clierr.UsageError("%s", msg.T("expires_too_far", list.MaxDays))
			}
			created := &portal.CreatedApiToken{}
			if err := c.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: mePath, Body: input}, created); err != nil {
				return explain(err, list.MaxActive)
			}
			return printSecret(f, created, "label_created")
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&name, "name", "", "a name you will recognize, e.g. the script or CI job (required)")
	flags.StringSliceVar(&scopes, "scope", nil, "what the token may do, repeatable (hsulab token scopes lists them)")
	flags.StringVar(&expires, "expires", "", "when it ends: days (90, 90d), weeks (12w) or 1y; at most a year (default: the Portal's)")
	_ = cmd.RegisterFlagCompletionFunc("scope", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return []string{"profile:read", "apps:read", "apps:write", "guests:write", "notifications:read", "notifications:write", "announcements:read", "announcements:write", "status:read"}, cobra.ShellCompDirectiveNoFileComp
	})
	return cmd
}

// explain adds what to do for the Portal's token errors.
func explain(err error, maxActive int) error {
	if api.IsCode(err, "too_many_tokens") {
		e := clierr.AsError(err)
		e.Message, e.Hint = msg.T("too_many", maxActive), msg.T("hint_too_many")
		return e
	}
	return err
}

// printSecret shows a token's secret once: on stdout (the table or JSON), with the warning on stderr.
func printSecret(f *cmdutil.Factory, created *portal.CreatedApiToken, label string) error {
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	tok := created.Item
	cmdutil.Status(f.IOStreams, "%s", msg.T("secret_once"))
	return printer.Print(created, func(t *output.Table) {
		t.Field(msg.T(label), tok.Name)
		t.Field(msg.T("label_secret"), created.Token)
		t.Field(msg.T("label_scopes"), scopesText(tok.Scopes))
		t.Field(msg.T("label_expires"), msg.T("expires_reminder", tok.ExpiresAt.Local().Format("2006-01-02")))
		if tok.PreviousValidUntil != nil {
			t.Field(msg.T("label_previous"), msg.T("previous_until", when(tok.PreviousValidUntil)))
		}
		t.Field(msg.T("label_use"), msg.T("use_hint", cmdutil.TokenEnv))
		t.Field("ID", tok.Id.String())
	})
}

// find resolves a token by ID, name or prefix among the listed ones (active first).
func find(ctx context.Context, c *api.Client, ref string, all bool) (*portal.ApiToken, error) {
	list, err := fetch(ctx, c, all)
	if err != nil {
		return nil, err
	}
	var matches []portal.ApiToken
	for _, tok := range list.Items {
		if tok.RevokedAt != nil {
			continue
		}
		if tok.Id.String() == ref || tok.Name == ref || (len(ref) >= 6 && strings.HasPrefix(tok.Prefix, strings.TrimSuffix(ref, "…"))) {
			matches = append(matches, tok)
		}
	}
	switch len(matches) {
	case 0:
		return nil, &clierr.Error{Exit: clierr.ExitNotFound, Code: "not_found", Message: msg.T("no_token", ref), Hint: msg.T("hint_list")}
	case 1:
		return &matches[0], nil
	}
	return nil, &clierr.Error{Exit: clierr.ExitUsage, Code: "ambiguous", Message: msg.T("ambiguous", ref), Hint: msg.T("hint_use_id")}
}

func newRotateCmd(f *cmdutil.Factory) *cobra.Command {
	var (
		overlap int
		yes     bool
	)
	cmd := &cobra.Command{
		Use:   "rotate <id|name|prefix>",
		Short: "Give a token a new secret; the old one keeps working for a while",
		Long: `Give the token a new secret, shown once. The old secret keeps working for --overlap hours (0–24,
default 24), long enough to update the CI secret; rotating again ends the older one at once. When
every script has the new secret, end the old one: hsulab token revoke-previous. Scopes and the end
date stay. Needs a recent identity check (hsulab auth verify).`,
		Example: `  hsulab token rotate ci-deploy
  hsulab token rotate ci-deploy --overlap 2 --yes`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if overlap < 0 || overlap > 24 {
				return clierr.UsageError("%s", msg.T("bad_overlap"))
			}
			c, err := client(f)
			if err != nil {
				return err
			}
			tok, err := find(cmd.Context(), c, args[0], false)
			if err != nil {
				return err
			}
			if err := cmdutil.ConfirmCtx(cmd.Context(), f.IOStreams, yes, msg.T("confirm_rotate", tok.Name, overlap)); err != nil {
				return err
			}
			// Left out, the Portal's default overlap (24 hours) applies.
			body := map[string]int{}
			if cmd.Flags().Changed("overlap") {
				body["overlapHours"] = overlap
			}
			created := &portal.CreatedApiToken{}
			if err := c.Do(cmd.Context(), api.Request{
				Method: http.MethodPost, Path: mePath + "/" + tok.Id.String() + "/rotate", Body: body,
			}, created); err != nil {
				return err
			}
			return printSecret(f, created, "label_rotated")
		},
	}
	cmd.Flags().IntVar(&overlap, "overlap", 24, "hours the old secret keeps working (0–24)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

func newRevokePreviousCmd(f *cmdutil.Factory) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "revoke-previous <id|name|prefix>",
		Short: "End a rotated token's old secret now",
		Long: `After hsulab token rotate, the old secret keeps working until the time rotate printed. Once every
script uses the new secret, end the old one now. The new secret is not affected.`,
		Example: `  hsulab token revoke-previous ci-deploy`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := client(f)
			if err != nil {
				return err
			}
			tok, err := find(cmd.Context(), c, args[0], false)
			if err != nil {
				return err
			}
			if tok.PreviousValidUntil == nil || !tok.PreviousValidUntil.After(f.Now()) {
				return noPrevious(tok.Name)
			}
			if err := cmdutil.ConfirmCtx(cmd.Context(), f.IOStreams, yes, msg.T("confirm_revoke_previous", tok.Name, when(tok.PreviousValidUntil))); err != nil {
				return err
			}
			updated := &portal.ApiToken{}
			if err := c.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: mePath + "/" + tok.Id.String() + "/revoke-previous"}, updated); err != nil {
				if api.IsCode(err, "not_found") {
					return noPrevious(tok.Name)
				}
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(updated, func(t *output.Table) {
				t.Field(msg.T("label_previous"), msg.T("previous_ended", tok.Name))
			})
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}

// noPrevious is the answer when a token has no old secret that still works.
func noPrevious(name string) error {
	return &clierr.Error{Exit: clierr.ExitNotFound, Code: "no_previous_secret", Message: msg.T("no_previous", name)}
}

func newRevokeCmd(f *cmdutil.Factory) *cobra.Command {
	var all, yes bool
	cmd := &cobra.Command{
		Use:   "revoke <id|name|prefix>",
		Short: "Revoke a token; it stops working at once",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := client(f)
			if err != nil {
				return err
			}
			tok, err := find(cmd.Context(), c, args[0], all)
			if err != nil {
				return err
			}
			question := msg.T("confirm_revoke", tok.Name, tok.Prefix)
			if all {
				question = msg.T("confirm_revoke_of", tok.Name, tok.Prefix, tok.Owner.Username)
			}
			if err := cmdutil.ConfirmCtx(cmd.Context(), f.IOStreams, yes, question); err != nil {
				return err
			}
			path := mePath
			if all {
				path = adminPath
			}
			if err := c.Do(cmd.Context(), api.Request{Method: http.MethodPost, Path: path + "/" + tok.Id.String() + "/revoke"}, nil); err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"revoked": tok.Id, "name": tok.Name}, func(t *output.Table) {
				t.Field(msg.T("label_revoked"), fmt.Sprintf("%s (%s…)", tok.Name, tok.Prefix))
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "administrators: revoke anyone's token")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	return cmd
}
