// Package cmdutil holds what every command shares: the dependency factory, the error model and
// small helpers for flags and confirmations.
package cmdutil

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
	"github.com/ncku-hsulab/hsulab-cli/internal/output"
)

// Factory builds dependencies lazily, so a command only pays for what it uses and tests can
// replace any of them.
type Factory struct {
	IOStreams *iostreams.IOStreams
	Config    func() (*config.Config, error)
	HTTP      func() *http.Client
	Auth      func() (*auth.Manager, error)
	Browser   func(url string) error
	Now       func() time.Time

	// Output is bound to the global --output/--jq flags by the root command.
	Output output.Options
}

// Printer builds the printer for the global output flags.
func (f *Factory) Printer() (*output.Printer, error) {
	opts := f.Output
	if opts.Format == "" {
		if cfg, err := f.Config(); err == nil {
			opts.Format = cfg.Output
		}
	}
	return output.New(f.IOStreams, opts)
}

// Portal returns an authenticated client for the Portal API.
func (f *Factory) Portal() (*api.Client, error) {
	if token := EnvToken(); token != "" {
		return f.envTokenPortal(token)
	}
	manager, creds, err := f.signedIn()
	if err != nil {
		return nil, err
	}
	resource := creds.Server.PortalResource
	return &api.Client{
		BaseURL: manager.Portal,
		HTTP:    f.HTTP(),
		Token:   tokenSource(manager, resource),
		Service: "Portal",
	}, nil
}

// Site returns an authenticated client for the website API.
func (f *Factory) Site() (*api.Client, error) {
	// The website API accepts the signed-in session only; an API 權杖 is for the Portal API.
	if UsingEnvToken() {
		return nil, SessionRequired(msg.T("what_website"))
	}
	manager, creds, err := f.signedIn()
	if err != nil {
		return nil, err
	}
	if creds.Server.WebsiteAPIBase == "" {
		return nil, &clierr.Error{
			Exit:    clierr.ExitError,
			Code:    "website_api_unavailable",
			Message: msg.T("no_website_api"),
			Hint:    msg.T("hint_no_website_api"),
		}
	}
	return &api.Client{
		BaseURL: creds.Server.WebsiteAPIBase,
		HTTP:    f.HTTP(),
		Token:   tokenSource(manager, creds.Server.WebsiteResource),
		Service: "website",
	}, nil
}

func (f *Factory) signedIn() (*auth.Manager, *auth.Credentials, error) {
	manager, err := f.Auth()
	if err != nil {
		return nil, nil, err
	}
	creds, err := manager.Credentials()
	if errors.Is(err, auth.ErrNoCredentials) {
		return nil, nil, clierr.ErrNotLoggedIn
	}
	if err != nil {
		return nil, nil, err
	}
	return manager, creds, nil
}

func tokenSource(manager *auth.Manager, resource string) api.TokenSource {
	return func(ctx context.Context, rejected string) (string, error) {
		token, err := manager.Token(ctx, resource, rejected)
		switch {
		case errors.Is(err, auth.ErrNoCredentials):
			return "", clierr.ErrNotLoggedIn
		case errors.Is(err, auth.ErrSessionEnded):
			return "", &clierr.Error{
				Exit:    clierr.ExitAuth,
				Code:    "session_ended",
				Message: msg.T("session_ended"),
				Hint:    msg.T("hint_login"),
			}
		}
		return token, err
	}
}
