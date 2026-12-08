package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Scopes requested at sign-in. `roles` lets the ID token describe the account; the APIs read
// current roles from the server on every request, never from the token.
const Scopes = "openid profile email roles offline_access"

// ScopeConnect is the OAuth scope of a sign-in that may only reach HsuLab Connect (`hsulab auth login --scope
// connect`, for shared servers). Portal narrows the session to it when the scope parameter names it (CLI_CONNECT_SCOPE).
const ScopeConnect = "connect"

// ConnectScopes is the scope requested for a connect-only sign-in: identity, refresh, and the connect scope.
const ConnectScopes = "openid offline_access " + ScopeConnect

// Access levels of a sign-in, as stored and shown.
const (
	AccessFull    = "full"
	AccessConnect = "connect"
)

// TokenResponse is a successful token endpoint answer.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	Scope        string `json:"scope"`
	// DeviceLink is the signed device link the sign-in approved with a passkey (CONNECT-BRIDGE D6).
	// Present only when the sign-in asked for it (Request.DeviceLink).
	DeviceLink *DeviceLinkGrant `json:"hsulab_device_link,omitempty"`
}

// DeviceLinkGrant is a signed hsulab.device-link/1 document returned by a browser sign-in: the
// canonical payload (base64url) and the passkey assertion over it.
type DeviceLinkGrant struct {
	Payload   string          `json:"payload"`
	Signature json.RawMessage `json:"signature"`
	// PasskeyRoot is the passkey that roots an empty chain (link 1). Present with a link of chainSeq 1.
	PasskeyRoot *PasskeyRoot `json:"passkeyRoot,omitempty"`
}

// PasskeyRoot is a passkey of the person, as Connect stores it (base64url credential ID and COSE key).
type PasskeyRoot struct {
	CredentialID string `json:"credentialId"`
	PublicKey    string `json:"publicKey"`
}

// OAuthError is an RFC 6749 error response.
type OAuthError struct {
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *OAuthError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Description)
	}
	return e.Code
}

// IsInvalidGrant reports whether the refresh token or code is no longer accepted: the
// session was revoked, expired, or the token was already used.
func IsInvalidGrant(err error) bool {
	var oe *OAuthError
	return errors.As(err, &oe) && oe.Code == "invalid_grant"
}

func postForm(ctx context.Context, client *http.Client, endpoint string, form url.Values) (*TokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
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
	token := &TokenResponse{}
	if err := json.Unmarshal(body, token); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	if token.AccessToken == "" {
		return nil, errors.New("token response has no access_token")
	}
	return token, nil
}

// Refresh exchanges the refresh token for an access token to one resource. The Portal rotates
// the refresh token on every use; the caller must store the returned one before anything else.
func Refresh(ctx context.Context, client *http.Client, server ServerConfig, refreshToken, resource string) (*TokenResponse, error) {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {server.ClientID},
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	return postForm(ctx, client, server.TokenEndpoint, form)
}

// Revoke asks the Portal to revoke a token (RFC 7009). Revoking the refresh token ends the
// CLI's sign-in on the server, including its entry under the account's signed-in devices.
func Revoke(ctx context.Context, client *http.Client, server ServerConfig, token string) error {
	if server.RevocationEndpoint == "" {
		return errors.New("the Portal does not advertise a revocation endpoint")
	}
	form := url.Values{
		"token":           {token},
		"token_type_hint": {"refresh_token"},
		"client_id":       {server.ClientID},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.RevocationEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("revoke token: HTTP %d", res.StatusCode)
	}
	return nil
}

func accessFrom(token *TokenResponse, now time.Time) AccessToken {
	lifetime := time.Duration(token.ExpiresIn) * time.Second
	if lifetime <= 0 {
		lifetime = time.Minute
	}
	return AccessToken{Token: token.AccessToken, Expiry: now.Add(lifetime)}
}

// identityFromIDToken reads display claims from the ID token. The token came straight from the
// token endpoint over TLS, which OpenID Connect Core §3.1.3.7 accepts in place of a signature
// check; it is used only to show who is signed in, never for authorization.
func identityFromIDToken(idToken string, server ServerConfig) (Identity, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return Identity{}, errors.New("malformed ID token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Identity{}, fmt.Errorf("decode ID token: %w", err)
	}
	var claims struct {
		Issuer   string          `json:"iss"`
		Audience json.RawMessage `json:"aud"`
		Subject  string          `json:"sub"`
		Name     string          `json:"name"`
		Username string          `json:"preferred_username"`
		Email    string          `json:"email"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Identity{}, fmt.Errorf("decode ID token: %w", err)
	}
	if claims.Issuer != server.Issuer {
		return Identity{}, fmt.Errorf("ID token issuer %q is not %q", claims.Issuer, server.Issuer)
	}
	if !audienceIncludes(claims.Audience, server.ClientID) {
		return Identity{}, errors.New("ID token was not issued to this CLI")
	}
	return Identity{Subject: claims.Subject, Username: claims.Username, Name: claims.Name, Email: claims.Email}, nil
}

func audienceIncludes(raw json.RawMessage, clientID string) bool {
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return single == clientID
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, aud := range many {
			if aud == clientID {
				return true
			}
		}
	}
	return false
}

func randomString(bytes int) (string, error) {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
