package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// LoginResult is a completed sign-in.
type LoginResult struct {
	Token    *TokenResponse
	Identity Identity
	// Scope is the access the sign-in asked for: ScopeConnect for a connect-only sign-in, empty for a full one.
	Scope string
}

// resources lists every API the sign-in may later obtain access tokens for. The Portal only
// refreshes into resources named at authorization time.
func resources(server ServerConfig) []string {
	list := []string{server.PortalResource}
	if server.WebsiteResource != "" {
		list = append(list, server.WebsiteResource)
	}
	return list
}

func finish(token *TokenResponse, server ServerConfig) (*LoginResult, error) {
	if token.RefreshToken == "" {
		return nil, errors.New("the Portal did not issue a refresh token for the CLI")
	}
	identity := Identity{}
	if token.IDToken != "" {
		var err error
		if identity, err = identityFromIDToken(token.IDToken, server); err != nil {
			return nil, err
		}
	}
	return &LoginResult{Token: token, Identity: identity}, nil
}

// Request describes a sign-in.
type Request struct {
	DeviceName string
	// Reverify asks the Portal for a fresh identity check before approval (OIDC max_age=0).
	// The resulting sign-in may perform actions that need recent verification for the same
	// five minutes as a web session.
	Reverify bool
	// DeviceLink is a base64url device-link/1 payload for this computer's key, offered on the
	// browser sign-in page (connect_link, CONNECT-BRIDGE D6). The device-code flow never offers it.
	DeviceLink string
	// ConnectKey is base64url(JCS({label, noiseKey, publicKey})): this computer's new key, sent so that Portal can
	// offer link 1 of an empty chain (CONNECT-BRIDGE D6, connect_key). connect_link wins when both are sent.
	ConnectKey string
	// ContinueURL is where the loopback page sends the browser after a sign-in that sent ConnectKey but came back
	// without a signed link (the chain exists, or has no passkey): the Portal page that adds this computer to the
	// signing devices. The same tab goes on, so the person never opens a second page (signing UX, 2026-12-03).
	ContinueURL string
	// LoginHint names the account a device-code sign-in is for (the one this computer last signed in to, or
	// --user). Portal then also asks that account's signed-in apps to approve, with a number to match.
	LoginHint string
	// Scope is ScopeConnect for a connect-only sign-in; empty asks for a full one.
	Scope string
	// MachineID is the enrolled hsulabd machine this computer is, when there is one. Portal labels the sign-in with
	// it and grants nothing by it (hsulab_machine_id).
	MachineID string
}

// oauthScope is the scope parameter this sign-in asks for.
func (r Request) oauthScope() string {
	if r.Scope == ScopeConnect {
		return ConnectScopes
	}
	return Scopes
}

// LoginScope is the stored access value for a sign-in made with this request.
func (r Request) LoginScope() string {
	if r.Scope == ScopeConnect {
		return AccessConnect
	}
	return AccessFull
}

func (r Request) params() url.Values {
	params := url.Values{"device_name": {r.DeviceName}}
	if r.Reverify {
		params.Set("max_age", "0")
	}
	if r.LoginHint != "" {
		params.Set("login_hint", r.LoginHint)
	}
	if r.MachineID != "" {
		params.Set(MachineParam, r.MachineID)
	}
	return params
}

// MachineParam is the authorization and device-request parameter naming this computer's enrolled machine.
const MachineParam = "hsulab_machine_id"

// ErrLoopbackUnavailable means no local port could be opened for the browser's redirect, which
// security software or a policy can forbid; the device-code sign-in needs no port.
var ErrLoopbackUnavailable = errors.New("cannot open a local port for the browser sign-in")

// BrowserLogin runs Authorization Code + PKCE with a loopback redirect (RFC 8252). open is
// called with the authorization URL; the caller also prints it in case no browser starts.
func BrowserLogin(ctx context.Context, client *http.Client, server ServerConfig, request Request, open func(string)) (*LoginResult, error) {
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLoopbackUnavailable, err)
	}
	defer func() { _ = listener.Close() }()
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", listener.Addr().(*net.TCPAddr).Port)

	verifier, err := randomString(48)
	if err != nil {
		return nil, err
	}
	state, err := randomString(24)
	if err != nil {
		return nil, err
	}
	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {server.ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {request.oauthScope()},
		"state":                 {state},
		"code_challenge":        {pkceChallenge(verifier)},
		"code_challenge_method": {"S256"},
		"resource":              resources(server),
	}
	for key, values := range request.params() {
		query[key] = values
	}
	if request.DeviceLink != "" {
		query.Set("connect_link", request.DeviceLink)
	} else if request.ConnectKey != "" {
		query.Set("connect_key", request.ConnectKey)
	}
	authorizeURL := server.AuthorizationEndpoint + "?" + query.Encode()

	type callback struct {
		token *TokenResponse
		err   error
	}
	results := make(chan callback, 1)
	command := "hsulab auth login"
	if request.Reverify {
		command = "hsulab auth verify"
	}
	handleCallback := func(ctx context.Context, q url.Values) (callback, callbackKind, string) {
		switch {
		case q.Get("state") != state:
			return callback{err: errors.New("sign-in response did not match this request (state mismatch)")}, callbackFailed, msg.T("page_state_mismatch")
		case q.Get("error") != "":
			oe := &OAuthError{Code: q.Get("error"), Description: q.Get("error_description")}
			if oe.Code == "access_denied" {
				return callback{err: oe}, callbackDenied, ""
			}
			return callback{err: oe}, callbackFailed, oe.Error()
		case q.Get("code") == "":
			return callback{err: errors.New("sign-in response has no authorization code")}, callbackFailed, msg.T("page_no_code")
		}
		token, err := postForm(ctx, client, server.TokenEndpoint, url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {q.Get("code")},
			"redirect_uri":  {redirectURI},
			"client_id":     {server.ClientID},
			"code_verifier": {verifier},
		})
		if err != nil {
			return callback{err: fmt.Errorf("exchange authorization code: %w", err)}, callbackFailed, err.Error()
		}
		if request.ContinueURL != "" && token.DeviceLink == nil {
			return callback{token: token}, callbackContinue, request.ContinueURL
		}
		return callback{token: token}, callbackSignedIn, ""
	}
	// Only the first callback counts; the page reflects the finished exchange, so it never
	// says 已登入 for a code the Portal then refused.
	var (
		mu       sync.Mutex
		handled  bool
		lastPage callbackKind
		lastNote string
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		page, detail := lastPage, lastNote
		if !handled {
			handled = true
			var result callback
			result, page, detail = handleCallback(ctx, r.URL.Query())
			lastPage, lastNote = page, detail
			results <- result
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", callbackCSP)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if page == callbackFailed {
			w.WriteHeader(http.StatusBadRequest)
		}
		_ = renderCallback(w, page, command, detail)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(listener) }()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	open(authorizeURL)

	var got callback
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case got = <-results:
	}
	if got.err != nil {
		return nil, got.err
	}
	return finish(got.token, server)
}

// DeviceCode is the user-facing part of a device authorization (RFC 8628).
type DeviceCode struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
	// Match is the two-digit number the person picks in the signed-in app that the Portal asked (login_hint).
	Match string `json:"hsulab_match,omitempty"`
}

// StartDevice requests a device code.
func StartDevice(ctx context.Context, client *http.Client, server ServerConfig, request Request) (*DeviceCode, error) {
	if server.DeviceAuthorizationEndpoint == "" {
		return nil, errors.New("this Portal does not offer device sign-in")
	}
	form := url.Values{
		"client_id": {server.ClientID},
		"scope":     {request.oauthScope()},
		"resource":  resources(server),
	}
	for key, values := range request.params() {
		form[key] = values
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.DeviceAuthorizationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		oe := &OAuthError{Status: res.StatusCode}
		if json.Unmarshal(body, oe) != nil || oe.Code == "" {
			oe.Code = fmt.Sprintf("http_%d", res.StatusCode)
		}
		return nil, oe
	}
	code := &DeviceCode{}
	if err := json.Unmarshal(body, code); err != nil {
		return nil, fmt.Errorf("decode device authorization: %w", err)
	}
	if code.DeviceCode == "" || code.UserCode == "" || code.VerificationURI == "" {
		return nil, errors.New("incomplete device authorization response")
	}
	if code.Interval <= 0 {
		code.Interval = 5
	}
	return code, nil
}

// pollUnit scales the server-given polling interval; tests shorten it.
var pollUnit = time.Second

// PollDevice waits until the code is approved, denied or expires.
func PollDevice(ctx context.Context, client *http.Client, server ServerConfig, code *DeviceCode) (*LoginResult, error) {
	interval := time.Duration(code.Interval) * pollUnit
	deadline := time.Now().Add(time.Duration(code.ExpiresIn) * time.Second)
	for {
		if code.ExpiresIn > 0 && time.Now().After(deadline) {
			return nil, &OAuthError{Code: "expired_token", Description: "the code expired before it was approved"}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
		token, err := postForm(ctx, client, server.TokenEndpoint, url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {code.DeviceCode},
			"client_id":   {server.ClientID},
		})
		var oe *OAuthError
		switch {
		case err == nil:
			return finish(token, server)
		case errors.As(err, &oe) && oe.Code == "authorization_pending":
			continue
		case errors.As(err, &oe) && oe.Code == "slow_down":
			interval += 5 * pollUnit
			continue
		default:
			return nil, err
		}
	}
}
