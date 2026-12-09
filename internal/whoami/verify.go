// Package whoami is the test service behind `hsulab service --test`: a small web page and JSON
// endpoint that show who the gateway says the visitor is, and whether the gateway's signed
// identity header (X-HsuLab-Identity) verifies against the Portal's published keys.
package whoami

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// KeysPath is where the Portal publishes the gateway's identity-signing keys (a JWKS).
const KeysPath = "/.well-known/hsulab-gateway-keys.json"

// Claims are the identity the gateway signed for one request.
type Claims struct {
	Issuer            string   `json:"iss"`
	Audience          audience `json:"aud"`
	Subject           string   `json:"sub"`
	PreferredUsername string   `json:"preferred_username,omitempty"`
	Email             string   `json:"email,omitempty"`
	Name              string   `json:"name,omitempty"`
	Roles             []string `json:"roles,omitempty"`
	Picture           string   `json:"picture,omitempty"`
	IssuedAt          int64    `json:"iat"`
	Expires           int64    `json:"exp"`
	ID                string   `json:"jti,omitempty"`
	TokenID           string   `json:"token_id,omitempty"`
	TokenKind         string   `json:"token_kind,omitempty"`
}

// audience is a JWT "aud": one string or a list.
type audience []string

func (a *audience) UnmarshalJSON(data []byte) error {
	var one string
	if err := json.Unmarshal(data, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// Failure is why a signature did not verify, with a stable code and a short Chinese reason.
type Failure struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (f *Failure) Error() string { return f.Code + ": " + f.Message }

func fail(code, message string) *Failure { return &Failure{Code: code, Message: message} }

// Verifier checks X-HsuLab-Identity tokens against the Portal's JWKS. Keys are cached and
// fetched again when a token names an unknown key (at most every few seconds).
type Verifier struct {
	Issuer  string // the Portal origin, e.g. https://portal.hsulab.net
	KeysURL string
	HTTP    *http.Client
	Now     func() time.Time
	// Skew is the clock difference tolerated for iat/exp.
	Skew time.Duration

	mu        sync.Mutex
	keys      map[string]any // kid → *ecdsa.PublicKey or ed25519.PublicKey
	fetchedAt time.Time
}

// NewVerifier verifies tokens issued by portal (an origin).
func NewVerifier(portal string, client *http.Client) *Verifier {
	portal = strings.TrimSuffix(portal, "/")
	return &Verifier{Issuer: portal, KeysURL: portal + KeysPath, HTTP: client, Now: time.Now, Skew: 30 * time.Second}
}

// refetchEvery bounds key fetches caused by unknown key IDs.
const refetchEvery = 10 * time.Second

// Verify checks a compact JWS for audience (the route's host name).
func (v *Verifier) Verify(ctx context.Context, token, aud string) (*Claims, *Header, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, fail("malformed", "不是有效的 JWS 格式")
	}
	header := &Header{}
	if err := decodeJSON(parts[0], header); err != nil {
		return nil, nil, fail("malformed", "無法解析 JWS 標頭")
	}
	if header.Alg != "ES256" && header.Alg != "EdDSA" {
		return nil, header, fail("unsupported_alg", fmt.Sprintf("不接受的演算法 %q（只接受 ES256、EdDSA）", header.Alg))
	}
	if header.Kid == "" {
		return nil, header, fail("missing_kid", "JWS 標頭缺少 kid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, header, fail("malformed", "簽章不是 base64url")
	}
	key, err := v.key(ctx, header.Kid)
	if err != nil {
		return nil, header, err
	}
	signed := []byte(parts[0] + "." + parts[1])
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if header.Alg != "ES256" {
			return nil, header, fail("alg_mismatch", "金鑰類型與演算法不符")
		}
		digest := sha256.Sum256(signed)
		if len(signature) != 64 || !ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
			return nil, header, fail("bad_signature", "簽章不符")
		}
	case ed25519.PublicKey:
		if header.Alg != "EdDSA" {
			return nil, header, fail("alg_mismatch", "金鑰類型與演算法不符")
		}
		if !ed25519.Verify(k, signed, signature) {
			return nil, header, fail("bad_signature", "簽章不符")
		}
	}
	claims := &Claims{}
	if err := decodeJSON(parts[1], claims); err != nil {
		return nil, header, fail("malformed", "無法解析簽章內容")
	}
	now := v.Now()
	switch {
	case claims.Issuer != v.Issuer:
		return claims, header, fail("wrong_issuer", fmt.Sprintf("簽發者是 %q，不是 %q", claims.Issuer, v.Issuer))
	case !slices.Contains(claims.Audience, aud):
		return claims, header, fail("wrong_audience", "對象（aud）不是這個網址 "+aud)
	case claims.Expires == 0 || now.Add(-v.Skew).Unix() >= claims.Expires:
		return claims, header, fail("expired", "簽章已過期")
	case claims.IssuedAt > now.Add(v.Skew).Unix():
		return claims, header, fail("not_yet_valid", "簽發時間在未來（時鐘不同步？）")
	case claims.Subject == "":
		return claims, header, fail("missing_sub", "缺少使用者識別（sub）")
	}
	return claims, header, nil
}

// Header is the JWS protected header.
type Header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ,omitempty"`
}

func decodeJSON(part string, out any) error {
	data, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

func (v *Verifier) key(ctx context.Context, kid string) (any, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if key, ok := v.keys[kid]; ok {
		return key, nil
	}
	if !v.fetchedAt.IsZero() && v.Now().Sub(v.fetchedAt) < refetchEvery {
		return nil, fail("unknown_key", fmt.Sprintf("Portal 沒有公布金鑰 %q", kid))
	}
	keys, err := v.fetch(ctx)
	v.fetchedAt = v.Now()
	if err != nil {
		return nil, fail("keys_unavailable", "無法取得 Portal 的公開金鑰："+err.Error())
	}
	v.keys = keys
	if key, ok := keys[kid]; ok {
		return key, nil
	}
	return nil, fail("unknown_key", fmt.Sprintf("Portal 沒有公布金鑰 %q", kid))
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (v *Verifier) fetch(ctx context.Context) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.KeysURL, nil)
	if err != nil {
		return nil, err
	}
	res, err := v.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	keys := map[string]any{}
	for _, k := range set.Keys {
		if k.Kid == "" {
			continue
		}
		if key, err := parseJWK(k); err == nil {
			keys[k.Kid] = key
		}
	}
	return keys, nil
}

func parseJWK(k jwk) (any, error) {
	x, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, err
	}
	switch {
	case k.Kty == "EC" && k.Crv == "P-256":
		y, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil || len(x) != 32 || len(y) != 32 {
			return nil, errors.New("bad P-256 key")
		}
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	case k.Kty == "OKP" && k.Crv == "Ed25519" && len(x) == ed25519.PublicKeySize:
		return ed25519.PublicKey(x), nil
	}
	return nil, fmt.Errorf("unsupported key %s/%s", k.Kty, k.Crv)
}
