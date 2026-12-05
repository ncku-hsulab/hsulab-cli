package cmdutil

import (
	"context"
	"os"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
)

// TokenEnv names the variable that holds an API 權杖 (hsp_…). When it is set, the CLI sends it as the bearer to
// the Portal API instead of the signed-in session, so scripts and CI need no `hsulab auth login`.
const TokenEnv = "HSULAB_TOKEN" //nolint:gosec // the variable's name, not a credential

// APITokenPrefix starts every API 權杖.
const APITokenPrefix = "hsp_"

// EnvToken is the API 權杖 in HSULAB_TOKEN, or "" when the variable is unset or empty.
func EnvToken() string { return strings.TrimSpace(os.Getenv(TokenEnv)) }

// UsingEnvToken reports whether the CLI runs on HSULAB_TOKEN rather than a signed-in session.
func UsingEnvToken() bool { return EnvToken() != "" }

// TokenLabel shows an API 權杖 by its prefix only, as the Portal lists it (the first 10 characters).
func TokenLabel(token string) string {
	if len(token) > 10 {
		return token[:10] + "…"
	}
	return token
}

// checkEnvToken refuses a value that is not an API 權杖 before it is sent anywhere.
func checkEnvToken(token string) error {
	if !strings.HasPrefix(token, APITokenPrefix) {
		return &clierr.Error{
			Exit: clierr.ExitUsage, Code: "bad_api_token",
			Message: msg.T("bad_env_token", TokenEnv), Hint: msg.T("hint_bad_env_token"),
		}
	}
	return nil
}

// envTokenPortal is the Portal client that sends HSULAB_TOKEN. A refused token is reported as such: there is no
// session to refresh.
func (f *Factory) envTokenPortal(token string) (*api.Client, error) {
	if err := checkEnvToken(token); err != nil {
		return nil, err
	}
	cfg, err := f.Config()
	if err != nil {
		return nil, err
	}
	portal, err := config.NormalizeOrigin(cfg.PortalURL())
	if err != nil {
		return nil, err
	}
	return &api.Client{
		BaseURL: portal,
		HTTP:    f.HTTP(),
		Service: "Portal",
		Token: func(_ context.Context, rejected string) (string, error) {
			if rejected != "" {
				return "", EnvTokenRejected()
			}
			return token, nil
		},
	}, nil
}

// EnvTokenRejected is the error when the Portal no longer accepts HSULAB_TOKEN.
func EnvTokenRejected() error {
	return &clierr.Error{
		Exit: clierr.ExitAuth, Code: "api_token_rejected",
		Message: msg.T("env_token_rejected", TokenEnv), Hint: msg.T("hint_env_token_rejected"),
	}
}

// SessionRequired is the error for a step that needs the signed-in session (the website API, HsuLab Connect,
// Passkey signing, sign-in itself) while only HSULAB_TOKEN is available.
func SessionRequired(what string) error {
	return &clierr.Error{
		Exit: clierr.ExitAuth, Code: "session_required",
		Message: msg.T("session_required", what, TokenEnv), Hint: msg.T("hint_session_required", TokenEnv),
	}
}
