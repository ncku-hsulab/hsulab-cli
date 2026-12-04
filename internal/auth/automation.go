package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"

	"github.com/ncku-hsulab/hsulab-cli/internal/automation"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
)

// AutomationGrantType is the token grant of the automation test account: a signed login document instead of a
// browser or a device code.
const AutomationGrantType = "urn:hsulab:params:oauth:grant-type:automation-key"

// AutomationDocumentType names the login document the automation key signs.
const AutomationDocumentType = "hsulab.automation-login/1"

// AutomationDocument is the login document. It is signed as its JCS (RFC 8785) bytes.
type AutomationDocument struct {
	Type      string `json:"type"`
	Origin    string `json:"origin"`
	Username  string `json:"username"`
	KeyID     string `json:"keyId"`
	Challenge string `json:"challenge"`
	IssuedAt  string `json:"issuedAt"`
}

type automationChallenge struct {
	ChallengeID string `json:"challengeId"`
	Challenge   string `json:"challenge"`
	ExpiresAt   string `json:"expiresAt"`
}

// AutomationLogin signs in with the automation key: it asks the Portal for a challenge, signs the login document
// and exchanges it at the token endpoint. The result is stored like any other sign-in, so refresh, bearer use and
// revocation are unchanged. Each call is a fresh sign-in, so it also serves as a re-verification (auth_time).
func AutomationLogin(ctx context.Context, client *http.Client, server ServerConfig, portalURL, username string, key ed25519.PrivateKey, now time.Time) (*LoginResult, error) {
	origin, err := config.NormalizeOrigin(portalURL)
	if err != nil {
		return nil, err
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("the automation key has no Ed25519 public key")
	}
	keyID := automation.KeyID(pub)
	challenge, err := requestChallenge(ctx, client, origin, username, keyID)
	if err != nil {
		return nil, err
	}
	payload, err := jcs.Marshal(AutomationDocument{
		Type:      AutomationDocumentType,
		Origin:    origin,
		Username:  username,
		KeyID:     keyID,
		Challenge: challenge.Challenge,
		IssuedAt:  now.UTC().Format("2006-01-02T15:04:05Z"),
	})
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"grant_type":   {AutomationGrantType},
		"client_id":    {server.ClientID},
		"challenge_id": {challenge.ChallengeID},
		"assertion":    {base64.RawURLEncoding.EncodeToString(payload)},
		"signature":    {base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload))},
		"resource":     resources(server),
		"scope":        {Scopes},
	}
	token, err := postForm(ctx, client, server.TokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	return finish(token, server)
}

// requestChallenge asks the Portal for a one-time challenge. The Portal answers the same way for unknown accounts
// and keys; only the token grant tells them apart.
func requestChallenge(ctx context.Context, client *http.Client, origin, username, keyID string) (*automationChallenge, error) {
	body, err := json.Marshal(map[string]string{"username": username, "keyId": keyID})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/api/v1/cli/automation/challenge", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		oe := &OAuthError{Status: res.StatusCode}
		if json.Unmarshal(data, oe) != nil || oe.Code == "" {
			oe.Code = fmt.Sprintf("http_%d", res.StatusCode)
		}
		return nil, oe
	}
	out := &automationChallenge{}
	if err := json.Unmarshal(data, out); err != nil {
		return nil, fmt.Errorf("decode automation challenge: %w", err)
	}
	if out.ChallengeID == "" || strings.TrimSpace(out.Challenge) == "" {
		return nil, errors.New("incomplete automation challenge")
	}
	return out, nil
}
