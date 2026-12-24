// Package authcmd implements `hsulab auth`: signing in, out, and inspecting the sign-in.
package authcmd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/automation"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/devicecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// NewCmd returns `hsulab auth`.
func NewCmd(f *cmdutil.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "auth",
		Short: "Sign in to the Portal and manage the CLI's credentials",
	}
	cmd.AddCommand(newLoginCmd(f), newVerifyCmd(f), newLogoutCmd(f), newStatusCmd(f), newTokenCmd(f))
	return cmd
}

type loginOptions struct {
	device     bool
	web        bool
	portal     string
	deviceName string
	noBrowser  bool
	user       string
	// scope is "" (the stored access, or full for a new sign-in), "full", or "connect" (HsuLab Connect only).
	scope string
	// skipChain is set when the sign-in runs inside the device-chain bootstrap itself: that bootstrap must not
	// start again, or a refused chain start would sign in again forever.
	skipChain bool
}

func newLoginCmd(f *cmdutil.Factory) *cobra.Command {
	opts := &loginOptions{}
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in through the Portal",
		Long: `Sign in through the Portal's single sign-on.

On a desktop the CLI opens the Portal in your browser and receives the result on a
local loopback address. On a server without a browser (SSH sessions are detected
automatically, or pass --device) it prints a link and a code: open the link on any
device, sign in, check the device details and approve. With --device on a desktop the
link also opens in the local browser, with the code filled in.

The sign-in appears in the Portal under your signed-in devices as "HsuLab CLI" and can
be revoked there. It has the same permissions as your account in the web interface.

Signing in is step 1 (登入帳號). To manage your HsuLab Connect machines, this computer also
needs step 2, authorize this computer (授權這台電腦): signing in only proves who you are, your
machines accept only changes signed by devices you approved, and the Portal can't approve on
your behalf. The browser continues to that approval right after sign-in; each computer does it
once.`,
		Example: `  hsulab auth login
  hsulab auth login --device
  hsulab auth login --scope connect
  hsulab auth login --portal http://localhost:5173`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmdutil.UsingEnvToken() {
				cmdutil.Status(f.IOStreams, "%s", msg.T("login_with_env_token", cmdutil.TokenEnv))
			}
			if opts.device && opts.web {
				return clierr.UsageError("%s", msg.T("device_and_web"))
			}
			if opts.scope != "" && opts.scope != auth.AccessFull && opts.scope != auth.AccessConnect {
				return clierr.UsageError("%s", msg.T("scope_invalid", opts.scope))
			}
			return runLogin(cmd.Context(), f, opts, false)
		},
	}
	cmd.Flags().StringVar(&opts.scope, "scope", "", msg.T("flag_scope"))
	cmd.Flags().BoolVar(&opts.device, "device", false, "use a code entered on another device (no local browser)")
	cmd.Flags().BoolVar(&opts.web, "web", false, "use the local browser even over SSH")
	cmd.Flags().BoolVar(&opts.noBrowser, "no-browser", false, "print the sign-in link instead of opening a browser")
	cmd.Flags().StringVar(&opts.portal, "portal", "", "Portal origin to sign in to, saved as the default (default "+config.DefaultPortal+")")
	cmd.Flags().StringVar(&opts.deviceName, "device-name", "", "name shown in the Portal's device list (default: this host name)")
	cmd.Flags().StringVar(&opts.user, "user", "", "with --device: also ask this account's signed-in apps to approve (default: the account last signed in here)")
	return cmd
}

func newVerifyCmd(f *cmdutil.Factory) *cobra.Command {
	opts := &loginOptions{}
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Confirm your identity again for actions that need a recent check",
		Long: `Some Portal actions, such as changing an application's OIDC or SAML settings, creating
client secrets or changing NAS access, need an identity check from the last five minutes,
exactly as in the web interface. verify runs the sign-in again and asks the Portal to check
your identity (passkey or email code) before you approve; the CLI may then perform those
actions for five minutes. The previous sign-in is replaced and revoked.

A person has to approve in the browser; coding agents should ask their user to run this.`,
		Example: `  hsulab auth verify
  hsulab auth verify --device`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmdutil.UsingEnvToken() {
				return cmdutil.SessionRequired(msg.T("what_verify"))
			}
			if opts.device && opts.web {
				return clierr.UsageError("%s", msg.T("device_and_web"))
			}
			return runLogin(cmd.Context(), f, opts, true)
		},
	}
	cmd.Flags().BoolVar(&opts.device, "device", false, "use a code entered on another device (no local browser)")
	cmd.Flags().BoolVar(&opts.web, "web", false, "use the local browser even over SSH")
	cmd.Flags().BoolVar(&opts.noBrowser, "no-browser", false, "print the sign-in link instead of opening a browser")
	return cmd
}

func runLogin(ctx context.Context, f *cmdutil.Factory, opts *loginOptions, reverify bool) error {
	cfg, err := f.Config()
	if err != nil {
		return err
	}
	if opts.portal != "" {
		if err := cfg.Set("portal", opts.portal); err != nil {
			return clierr.UsageError("%v", err)
		}
		if err := cfg.Save(); err != nil {
			return err
		}
	}
	manager, err := f.Auth()
	if err != nil {
		return err
	}
	if opts.portal != "" {
		// The manager was bound to the previous default before --portal was applied.
		manager.Portal = cfg.Portal
	}
	server, err := auth.Discover(ctx, f.HTTP(), manager.Portal)
	if err != nil {
		return err
	}
	deviceName := opts.deviceName
	if deviceName == "" && reverify {
		if creds, err := manager.Credentials(); err == nil {
			deviceName = creds.DeviceName
		}
	}
	if deviceName == "" {
		deviceName, _ = os.Hostname()
	}
	deviceName = sanitizeDeviceName(deviceName)
	request := auth.Request{DeviceName: deviceName, Reverify: reverify}
	// A new sign-in is full unless --scope connect asks for Connect only; a re-verification keeps the stored access.
	scope := opts.scope
	if scope == "" && reverify {
		if creds, err := manager.Credentials(); err == nil {
			scope = creds.AccessLevel()
		}
	}
	if scope == auth.AccessConnect {
		request.Scope = auth.ScopeConnect
	}
	if machineID, ok := localMachineID(ctx); ok {
		request.MachineID = machineID
	}

	streams := f.IOStreams
	var result *auth.LoginResult
	var linkKey *devicekey.Key
	noDisplay := isHeadless()
	account, err := automation.FromEnv()
	if err != nil {
		return err
	}
	switch {
	case account != nil:
		// The automation account signs its own login document: no browser and no code. Every sign-in is fresh, so
		// re-verification works the same way.
		if result, err = automationLogin(ctx, f, server, manager.Portal, account); err != nil {
			return err
		}
	case opts.device || (!opts.web && noDisplay):
		request.LoginHint = opts.user
		if request.LoginHint == "" {
			if creds, err := manager.Credentials(); err == nil {
				request.LoginHint = creds.Identity.Username
			}
		}
		code, err := auth.StartDevice(ctx, f.HTTP(), server, request)
		if err != nil {
			return fmt.Errorf("%s: %w", msg.T("start_device_login"), err)
		}
		if code.Match != "" {
			// The account's signed-in apps were asked too: tapping the matching number there approves this sign-in.
			cmdutil.Status(streams, "%s", msg.T("device_code_match", code.Match))
		}
		link := code.VerificationURIComplete
		if link == "" {
			link = code.VerificationURI
		}
		minutes := max(code.ExpiresIn/60, 1)
		// With a local browser (--device on a desktop), open the link with the code filled in;
		// the Portal shows the code large so it can be compared with the one printed here.
		if !opts.noBrowser && !noDisplay && code.VerificationURIComplete != "" && f.Browser(code.VerificationURIComplete) == nil {
			cmdutil.Status(streams, "%s", msg.T("device_code_opened", deviceName, code.UserCode, link, minutes))
		} else {
			cmdutil.Status(streams, "%s", msg.T("device_code_manual", deviceName, link, code.UserCode, minutes))
		}
		result, err = auth.PollDevice(ctx, f.HTTP(), server, code)
		if err != nil {
			return loginError(err)
		}
	default:
		ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		// D6 connect_key: a browser sign-in tells Portal this computer's new key, so Portal can offer link 1 of an
		// empty chain (not sent with --device). A key that cannot be encoded is simply not sent.
		if key, keyErr := devicekey.Load(manager.Portal); keyErr == nil {
			if param, paramErr := connectKeyParam(key, deviceName); paramErr == nil {
				request.ConnectKey = param
				linkKey = key
			}
		}
		if linkKey != nil && !opts.noBrowser {
			// Without a signed link back, the same tab goes on to add this computer to the signing devices.
			request.ContinueURL = manager.Portal + "/security/devices/link?key=" + url.QueryEscape(linkKey.KeyID())
		}
		if linkKey != nil {
			// The browser shows this fingerprint for the key it will approve; the person compares it before approving.
			cmdutil.Status(streams, "%s", msg.T("key_fingerprint", fingerprintFor(linkKey.Ed25519Public())))
		}
		result, err = auth.BrowserLogin(ctx, f.HTTP(), server, request, func(url string) {
			if opts.noBrowser || f.Browser(url) != nil {
				cmdutil.Status(streams, "%s", msg.T("open_link", url))
			} else {
				cmdutil.Status(streams, "%s", msg.T("browser_opened", url))
			}
			cmdutil.Status(streams, "%s", msg.T("waiting_sign_in"))
		})
		if err != nil {
			return browserLoginError(err)
		}
	}
	result.Scope = request.Scope
	if err := manager.Save(ctx, server, result, deviceName); err != nil {
		return fmt.Errorf("%s: %w", msg.T("save_credentials"), err)
	}
	if linkKey != nil && result.Token.DeviceLink != nil {
		// Portal approved link 1 with a passkey. When that does not store, say why in one line before the link page.
		if client, err := connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal)); err == nil {
			if err := finishPasskeyRoot(ctx, streams, client, result.Token.DeviceLink, linkKey, deviceName); err != nil {
				cmdutil.Status(streams, "%s", d6FallbackLine(err))
				if os.Getenv("HSULAB_DEBUG") != "" {
					cmdutil.Status(streams, "debug: %v", err)
				}
			}
		}
	}
	// The ID token carries only the subject; the Portal reports the account itself. This is
	// also the first authenticated call, so it proves the new sign-in works.
	identity, err := currentAccount(ctx, f)
	if err != nil {
		return fmt.Errorf(msg.T("portal_rejects_login"), err)
	}
	if err := manager.SetIdentity(identity); err != nil {
		return err
	}
	// After sign-in the device chain must include this computer. The bootstrap starts the chain or runs
	// the browser link itself, so the person never has to run a setup command (any sign-in mode).
	if result.Scope == auth.ScopeConnect {
		// A connect-only sign-in cannot sign device links; it only reaches Connect (for a shared server).
		cmdutil.Status(streams, "%s", msg.T("connect_only_no_chain"))
	} else if !opts.skipChain {
		session := DeviceSession(f)
		// The browser that approved this sign-in got this computer's key (connect_key) and, when the chain already
		// exists, continues to the signing page for it on its own: no second tab (signing UX, 2026-12-03).
		session.HandOff = linkKey != nil && result.Token.DeviceLink == nil && !opts.noBrowser
		if err := devicecmd.EnsureChain(ctx, f, session, deviceName, opts.noBrowser); err != nil {
			// The sign-in worked. `machine add` and `device` commands try the same step again.
			cmdutil.Status(streams, "%s", msg.T("chain_later", err))
		}
	}
	result.Identity = identity
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	view := statusView{Portal: manager.Portal, Identity: result.Identity, DeviceName: deviceName, Store: manager.Store.Location(), WebsiteAPI: server.WebsiteAPIBase, Access: accessOf(result.Scope)}
	return printer.Print(view, func(t *output.Table) {
		t.Field("Signed in to", manager.Portal)
		t.Field("Account", accountLabel(result.Identity))
		t.Field("Device", deviceName)
		t.Field(msg.T("label_access"), accessLabel(view.Access))
		t.Field("Credentials", manager.Store.Location())
	})
}

// currentAccount reads the signed-in account from the Portal.
func currentAccount(ctx context.Context, f *cmdutil.Factory) (auth.Identity, error) {
	client, err := f.Portal()
	if err != nil {
		return auth.Identity{}, err
	}
	me := &portal.User{}
	if err := client.Do(ctx, api.Request{Method: http.MethodGet, Path: "/api/v1/me"}, me); err != nil {
		return auth.Identity{}, err
	}
	return auth.Identity{Subject: me.Id.String(), Username: me.Username, Name: me.DisplayName, Email: string(me.Email)}, nil
}

// DeviceSession are the sign-in hooks the device commands use: the same browser sign-in as `auth login`.
func DeviceSession(f *cmdutil.Factory) devicecmd.Session {
	return devicecmd.Session{
		NeedsSignIn: func(ctx context.Context) (bool, error) {
			usable, err := hasUsableSignIn(ctx, f)
			return !usable, err
		},
		Ensure: func(ctx context.Context) error { return EnsureSignedIn(ctx, f) },
		Login:  func(ctx context.Context) error { return ReverifyInline(ctx, f) },
	}
}

// EnsureSignedIn signs the person in through the browser when there is no usable sign-in: none stored,
// or the Portal ended it. It does nothing when the stored sign-in still works.
func EnsureSignedIn(ctx context.Context, f *cmdutil.Factory) error {
	// With HSULAB_TOKEN there is no session to sign in to, and a script must not open a browser.
	if cmdutil.UsingEnvToken() {
		return cmdutil.SessionRequired(msg.T("what_signed_in_step"))
	}
	usable, err := hasUsableSignIn(ctx, f)
	if err != nil {
		return err
	}
	// Nobody sees the sign-in link of a program that runs hsulab: say what to run instead of waiting for a person.
	if !usable && !automation.Requested() && !f.IOStreams.CanPrompt() {
		return clierr.ErrNotLoggedIn
	}
	return ensureSignedInWith(f.IOStreams, usable, func() error { return LoginInline(ctx, f) })
}

// hasUsableSignIn reports whether a stored sign-in still gets tokens from the Portal.
func hasUsableSignIn(ctx context.Context, f *cmdutil.Factory) (bool, error) {
	manager, err := f.Auth()
	if err != nil {
		return false, err
	}
	creds, err := manager.Credentials()
	if errors.Is(err, auth.ErrNoCredentials) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	checkCtx, cancel := context.WithTimeout(ctx, signInCheckTimeout)
	defer cancel()
	_, tokenErr := manager.Token(checkCtx, creds.Server.PortalResource, "")
	switch {
	case tokenErr == nil:
		return true, nil
	case errors.Is(tokenErr, auth.ErrNoCredentials), errors.Is(tokenErr, auth.ErrSessionEnded):
		return false, nil
	case checkCtx.Err() != nil && ctx.Err() == nil:
		return false, &clierr.Error{
			Exit: clierr.ExitError, Code: "portal_unreachable",
			Message: msg.T("portal_unreachable"), Err: tokenErr,
		}
	}
	return false, tokenErr
}

// ensureSignedInWith runs login only when the sign-in is not usable.
func ensureSignedInWith(streams *iostreams.IOStreams, usable bool, login func() error) error {
	if usable {
		return nil
	}
	if automation.Requested() {
		cmdutil.Status(streams, "%s", msg.T("not_signed_in_automation"))
	} else {
		cmdutil.Status(streams, "%s", msg.T("not_signed_in_opening"))
	}
	return login()
}

// automationLogin signs in with the automation key named by the environment.
func automationLogin(ctx context.Context, f *cmdutil.Factory, server auth.ServerConfig, portal string, account *automation.Account) (*auth.LoginResult, error) {
	key, err := account.Key()
	if err != nil {
		return nil, err
	}
	cmdutil.Status(f.IOStreams, "%s", msg.T("automation_signing_in", account.Username))
	result, err := auth.AutomationLogin(ctx, f.HTTP(), server, portal, account.Username, key, f.Now())
	if err == nil {
		return result, nil
	}
	var oe *auth.OAuthError
	switch {
	case errors.As(err, &oe) && oe.Code == "rate_limited":
		return nil, &clierr.Error{Exit: clierr.ExitRateLimited, Code: "rate_limited", Message: msg.T("automation_rate_limited"), Err: err}
	case errors.As(err, &oe) && oe.Code == "invalid_grant":
		return nil, &clierr.Error{Exit: clierr.ExitAuth, Code: "invalid_grant", Message: msg.T("automation_refused", account.Username), Hint: msg.T("automation_refused_hint"), Err: err}
	}
	return nil, loginError(err)
}

// LoginInline runs the same sign-in as `hsulab auth login`, with its defaults.
func LoginInline(ctx context.Context, f *cmdutil.Factory) error {
	return runLogin(ctx, f, &loginOptions{}, false)
}

// ReverifyInline signs in again through the browser with a fresh identity check (max_age=0). It is how a chain start
// gets a recent sign-in: the device-code flow does not refresh auth_time. It does not start the chain again.
func ReverifyInline(ctx context.Context, f *cmdutil.Factory) error {
	return runLogin(ctx, f, &loginOptions{web: true, skipChain: true}, true)
}

// browserLoginError is loginError for the browser sign-in, which also fails when no local port can be opened
// for the redirect (security software or a policy); the device-code sign-in needs none.
func browserLoginError(err error) error {
	if errors.Is(err, auth.ErrLoopbackUnavailable) {
		return &clierr.Error{
			Exit: clierr.ExitError, Code: "loopback_unavailable",
			Message: msg.T("loopback_unavailable"), Hint: msg.T("loopback_hint"), Err: err,
		}
	}
	return loginError(err)
}

func loginError(err error) error {
	var oe *auth.OAuthError
	if errors.As(err, &oe) {
		switch oe.Code {
		case "access_denied":
			return &clierr.Error{Exit: clierr.ExitAuth, Code: "access_denied", Message: msg.T("login_denied")}
		case "expired_token":
			return &clierr.Error{Exit: clierr.ExitAuth, Code: "expired_token", Message: msg.T("login_code_expired"), Hint: msg.T("login_code_hint")}
		}
		return &clierr.Error{Exit: clierr.ExitAuth, Code: oe.Code, Message: msg.T("login_failed", oe.Error()), Err: err}
	}
	return err
}

// isHeadless reports whether no local browser can be expected; tests replace it.
var isHeadless = headless

// headless reports whether no local browser can be expected.
func headless() bool {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return true
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "freebsd" {
		return os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == ""
	}
	return false
}

func sanitizeDeviceName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	cleaned := strings.TrimSpace(b.String())
	if runes := []rune(cleaned); len(runes) > 64 {
		cleaned = string(runes[:64])
	}
	return cleaned
}

type statusView struct {
	Portal     string        `json:"portal"`
	Identity   auth.Identity `json:"account"`
	DeviceName string        `json:"deviceName,omitempty"`
	SignedInAt *time.Time    `json:"signedInAt,omitempty"`
	Store      string        `json:"credentialStore"`
	WebsiteAPI string        `json:"websiteApi,omitempty"`
	Active     *bool         `json:"active,omitempty"`
	// Credential is what commands send: "session" (the sign-in) or "api_token" (HSULAB_TOKEN).
	Credential string `json:"credential"`
	APIToken   string `json:"apiToken,omitempty"`
	// Access is what the sign-in may reach: "full", or "connect" (HsuLab Connect only).
	Access string `json:"access,omitempty"`
}

// accessOf is the stored access value of a sign-in made with scope (auth.ScopeConnect or empty).
func accessOf(scope string) string {
	if scope == auth.ScopeConnect {
		return auth.AccessConnect
	}
	return auth.AccessFull
}

func accessLabel(access string) string {
	if access == auth.AccessConnect {
		return msg.T("access_connect")
	}
	return msg.T("access_full")
}

// tokenStatus is auth status when HSULAB_TOKEN is set: whose token it is, checked with the Portal.
func tokenStatus(ctx context.Context, f *cmdutil.Factory, token string) error {
	identity, err := currentAccount(ctx, f)
	if err != nil {
		return err
	}
	cfg, err := f.Config()
	if err != nil {
		return err
	}
	active := true
	view := statusView{Portal: cfg.PortalURL(), Identity: identity, Active: &active, Credential: "api_token", APIToken: cmdutil.TokenLabel(token)}
	printer, err := f.Printer()
	if err != nil {
		return err
	}
	return printer.Print(view, func(t *output.Table) {
		t.Field("Portal", view.Portal)
		t.Field("Account", accountLabel(identity))
		t.Field(msg.T("label_credential"), msg.T("credential_token", cmdutil.TokenLabel(token), cmdutil.TokenEnv))
		t.Field(msg.T("label_note"), msg.T("token_mode_note"))
		t.Field("Status", "active")
	})
}

func accountLabel(id auth.Identity) string {
	switch {
	case id.Username != "" && id.Name != "":
		return fmt.Sprintf("%s (%s)", id.Username, id.Name)
	case id.Username != "":
		return id.Username
	case id.Email != "":
		return id.Email
	}
	return id.Subject
}

func newLogoutCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Revoke the CLI's sign-in and delete local credentials",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			manager, err := f.Auth()
			if err != nil {
				return err
			}
			revoked, err := manager.Logout(cmd.Context())
			if errors.Is(err, auth.ErrNoCredentials) {
				return clierr.ErrNotLoggedIn
			}
			if err != nil {
				return err
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			return printer.Print(map[string]any{"portal": manager.Portal, "revoked": revoked}, func(t *output.Table) {
				t.Field("Signed out of", manager.Portal)
				if !revoked {
					t.Field("Note", "the Portal could not be reached; revoke \"HsuLab CLI\" under signed-in devices")
				}
			})
		},
	}
}

func newStatusCmd(f *cmdutil.Factory) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show which account the CLI is signed in as",
		Long: `Show the stored sign-in and check with the Portal that it is still accepted. When HSULAB_TOKEN holds an
API 權杖, commands use it instead of the sign-in, and status says so.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if token := cmdutil.EnvToken(); token != "" {
				return tokenStatus(cmd.Context(), f, token)
			}
			manager, err := f.Auth()
			if err != nil {
				return err
			}
			creds, err := manager.Credentials()
			if errors.Is(err, auth.ErrNoCredentials) {
				return clierr.ErrNotLoggedIn
			}
			if err != nil {
				return err
			}
			identity, tokenErr := currentAccount(cmd.Context(), f)
			var cliErr *clierr.Error
			if errors.As(tokenErr, &cliErr) && cliErr.Exit == clierr.ExitAuth {
				return cliErr
			}
			active := tokenErr == nil
			if active {
				creds.Identity = identity
				_ = manager.SetIdentity(identity)
			}
			printer, err := f.Printer()
			if err != nil {
				return err
			}
			signedIn := creds.SignedInAt
			view := statusView{
				Portal: creds.Portal, Identity: creds.Identity, DeviceName: creds.DeviceName, SignedInAt: &signedIn,
				Store: manager.Store.Location(), WebsiteAPI: creds.Server.WebsiteAPIBase, Active: &active,
				Credential: "session", Access: creds.AccessLevel(),
			}
			return printer.Print(view, func(t *output.Table) {
				t.Field("Portal", creds.Portal)
				t.Field("Account", accountLabel(creds.Identity))
				t.Field(msg.T("label_credential"), msg.T("credential_session"))
				t.Field(msg.T("label_access"), accessLabel(view.Access))
				t.Field("Device", creds.DeviceName)
				t.Field("Signed in", creds.SignedInAt.Local().Format(time.DateTime))
				t.Field("Credentials", manager.Store.Location())
				if creds.Server.WebsiteAPIBase != "" {
					t.Field("Website API", creds.Server.WebsiteAPIBase)
				}
				if active {
					t.Field("Status", "active")
				} else {
					t.Field("Status", "could not verify: "+tokenErr.Error())
				}
			})
		},
	}
}

func newTokenCmd(f *cmdutil.Factory) *cobra.Command {
	var resource string
	cmd := &cobra.Command{
		Use:   "token",
		Short: "Print a short-lived access token for scripts",
		Long: `Print a short-lived (about five minutes) bearer token for the Portal or website API.
Prefer ` + "`hsulab api`" + `, which refreshes tokens automatically. Treat the output as a secret.
For a long-lived token for scripts and CI, create an API 權杖 with ` + "`hsulab token create`" + `.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmdutil.UsingEnvToken() {
				return cmdutil.SessionRequired(msg.T("what_access_token"))
			}
			manager, err := f.Auth()
			if err != nil {
				return err
			}
			creds, err := manager.Credentials()
			if errors.Is(err, auth.ErrNoCredentials) {
				return clierr.ErrNotLoggedIn
			}
			if err != nil {
				return err
			}
			target := creds.Server.PortalResource
			switch resource {
			case "portal":
			case "website":
				if creds.Server.WebsiteResource == "" {
					return clierr.UsageError("%s", msg.T("no_website_api"))
				}
				target = creds.Server.WebsiteResource
			default:
				return clierr.UsageError("%s", msg.T("bad_resource"))
			}
			token, err := manager.Token(cmd.Context(), target, "")
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(f.IOStreams.Out, token)
			return err
		},
	}
	cmd.Flags().StringVar(&resource, "resource", "portal", "API the token is for: portal or website")
	return cmd
}

// BrowserUnavailable reports whether this computer cannot open a browser for a sign-in (SSH session or a
// headless Linux host). A sign-in then has to be approved on another device.
func BrowserUnavailable() bool { return isHeadless() }

// SignedIn reports whether a stored sign-in still gets tokens from the Portal.
func SignedIn(ctx context.Context, f *cmdutil.Factory) (bool, error) { return hasUsableSignIn(ctx, f) }

// HasStoredSignIn reports whether credentials are stored for the Portal. It reads only the local store, so a
// menu can be shown at once; whether the sign-in still works is checked (with a deadline) afterwards.
func HasStoredSignIn(f *cmdutil.Factory) (bool, error) {
	manager, err := f.Auth()
	if err != nil {
		return false, err
	}
	if _, err := manager.Credentials(); errors.Is(err, auth.ErrNoCredentials) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return true, nil
}

// signInCheckTimeout bounds the Portal call that checks a stored sign-in. A dead network must not hold the person
// at a blank screen.
const signInCheckTimeout = 15 * time.Second

// localMachineID is the machine ID of this computer's hsulabd when it runs and is enrolled (the same answer
// machinecmd gives; kept here so this package does not depend on the machine commands).
func localMachineID(ctx context.Context) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var st localapi.Status
	if err := localapi.NewClient(localapi.Endpoint).Get(ctx, "status", &st); err != nil {
		return "", false
	}
	if st.MachineID == "" || st.Removed {
		return "", false
	}
	return st.MachineID, true
}
