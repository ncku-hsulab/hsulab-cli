package connect

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
)

// Resource is the audience of Connect access tokens (CONNECT-BRIDGE P6).
const Resource = "https://connect.hsulab.net"

// tokenMargin is how long before expiry a cached token is replaced (CONNECT-BRIDGE P6).
const tokenMargin = 60 * time.Second

// tokenPath is the Portal endpoint that mints Connect tokens for the signed-in person.
const tokenPath = "/api/v1/me/connect-token" //nolint:gosec // a URL path, not a credential

// ServerURL is the Connect API base. HSULAB_CONNECT overrides it for testing and staging.
func ServerURL() string {
	if v := os.Getenv("HSULAB_CONNECT"); v != "" {
		return strings.TrimSuffix(v, "/")
	}
	return "https://connect.hsulab.net/api/v1"
}

// PortalClient returns the signed-in Portal API client. Tokens are minted through it, with the
// person's normal Portal bearer token.
type PortalClient func() (*api.Client, error)

// Tokens hands out one Connect access token at a time. A token is reused until tokenMargin before
// its expiry, then a new one is minted through the Portal.
type Tokens struct {
	portal PortalClient
	now    func() time.Time

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// NewTokens returns a token cache that mints through portal.
func NewTokens(portal PortalClient) *Tokens {
	return &Tokens{portal: portal, now: time.Now}
}

// Token returns a valid Connect token.
func (t *Tokens) Token(ctx context.Context) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.token != "" && t.now().Before(t.expiry.Add(-tokenMargin)) {
		return t.token, nil
	}
	portal, err := t.portal()
	if err != nil {
		return "", err
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	req := api.Request{Method: http.MethodPost, Path: tokenPath, Body: map[string]string{"resource": Resource}}
	if err := portal.Do(ctx, req, &out); err != nil {
		return "", err
	}
	if out.AccessToken == "" || out.ExpiresIn <= 0 {
		return "", errors.New("the Portal returned no Connect token")
	}
	t.token = out.AccessToken
	t.expiry = t.now().Add(time.Duration(out.ExpiresIn) * time.Second)
	return t.token, nil
}

// Forget drops the cached token, for example after Connect refused it.
func (t *Tokens) Forget() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.token = ""
}

// NewAuthorizedClient returns a Connect client whose requests carry a Connect token from tokens.
// A 401 from Connect drops the cached token, so the next request mints a fresh one.
func NewAuthorizedClient(hc *http.Client, tokens *Tokens) (*ClientWithResponses, error) {
	editor := func(ctx context.Context, req *http.Request) error {
		token, err := tokens.Token(ctx)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		return nil
	}
	client := *hc
	client.Transport = &forgetOn401{base: hc.Transport, tokens: tokens}
	return NewClientWithResponses(ServerURL(), WithHTTPClient(&client), WithRequestEditorFn(editor))
}

// forgetOn401 drops the cached Connect token when Connect answers 401.
type forgetOn401 struct {
	base   http.RoundTripper
	tokens *Tokens
}

func (f *forgetOn401) RoundTrip(req *http.Request) (*http.Response, error) {
	base := f.base
	if base == nil {
		base = http.DefaultTransport
	}
	res, err := base.RoundTrip(req)
	if err == nil && res.StatusCode == http.StatusUnauthorized {
		f.tokens.Forget()
	}
	return res, err
}
