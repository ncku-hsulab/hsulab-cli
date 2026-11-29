package whoami

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var b64 = base64.RawURLEncoding

// fakePortal publishes a JWKS and signs identity headers like the gateway will.
type fakePortal struct {
	mu      sync.Mutex
	ec      *ecdsa.PrivateKey
	ed      ed25519.PrivateKey
	keys    []map[string]string
	fetches int
	srv     *httptest.Server
}

func newFakePortal(t *testing.T) *fakePortal {
	t.Helper()
	p := &fakePortal{}
	var err error
	if p.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if _, p.ed, err = ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	raw, err := p.ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	p.keys = []map[string]string{
		{"kty": "EC", "crv": "P-256", "kid": "ec-1", "x": b64.EncodeToString(raw[1:33]), "y": b64.EncodeToString(raw[33:])},
	}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != KeysPath {
			http.NotFound(w, r)
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		p.fetches++
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": p.keys})
	}))
	t.Cleanup(p.srv.Close)
	return p
}

// rotate publishes the Ed25519 key as well, as after a key rotation.
func (p *fakePortal) rotate() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = append(p.keys, map[string]string{"kty": "OKP", "crv": "Ed25519", "kid": "ed-2", "x": b64.EncodeToString(p.ed.Public().(ed25519.PublicKey))})
}

func (p *fakePortal) sign(t *testing.T, alg, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
	var sig []byte
	switch alg {
	case "ES256":
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, p.ec, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "EdDSA":
		var err error
		if sig, err = p.ed.Sign(rand.Reader, []byte(input), crypto.Hash(0)); err != nil {
			t.Fatal(err)
		}
	}
	return input + "." + b64.EncodeToString(sig)
}

func (p *fakePortal) claims(host string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss": p.srv.URL, "aud": host, "sub": "u-1", "preferred_username": "alice", "email": "alice@hsulab.test",
		"name": "陳愛麗", "roles": []string{"member", "website:editor"}, "picture": "https://portal.test/avatar.png",
		"iat": now, "exp": now + 60, "jti": "j-1",
	}
}

// gateway sends a request to the whoami server the way the apps gateway forwards one, and
// returns the status, content type and body.
func gateway(t *testing.T, handler http.Handler, path string, headers map[string]string) (int, string, string) {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://nb.int.hsulab.test"+path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	res := rec.Result()
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header.Get("Content-Type"), string(body)
}

func report(t *testing.T, body string) Report {
	t.Helper()
	var r Report
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("whoami JSON: %v\n%s", err, body)
	}
	return r
}

func TestSignedIdentityVerifies(t *testing.T) {
	portal := newFakePortal(t)
	server := &Server{Verifier: NewVerifier(portal.srv.URL, portal.srv.Client())}
	server.SetAudience("nb.int.hsulab.test")
	headers := map[string]string{
		"X-HsuLab-Identity":                 portal.sign(t, "ES256", "ec-1", portal.claims("nb.int.hsulab.test")),
		"X-Auth-Request-User":               "u-1",
		"X-Auth-Request-Preferred-Username": "alice",
		"X-Auth-Request-Email":              "alice@hsulab.test",
		"X-Auth-Request-Name":               "%E9%99%B3%E6%84%9B%E9%BA%97",
		"X-Auth-Request-Groups":             "member,website:editor",
		"X-Forwarded-For":                   "10.70.1.5",
		"Cookie":                            "secret=1",
	}
	status, contentType, body := gateway(t, server, "/api/whoami", headers)
	if status != http.StatusOK || !strings.HasPrefix(contentType, "application/json") {
		t.Fatalf("status %d %s", status, contentType)
	}
	r := report(t, body)
	if r.Signature.Status != "verified" || r.Signature.KeyID != "ec-1" || r.Identity.Source != "signature" {
		t.Fatalf("signature: %+v", r.Signature)
	}
	if r.Identity.Name != "陳愛麗" || r.Identity.Username != "alice" || strings.Join(r.Identity.Roles, ",") != "member,website:editor" {
		t.Fatalf("identity: %+v", r.Identity)
	}
	for _, h := range r.Headers {
		if h.Name == "cookie" {
			t.Fatal("unrelated headers such as cookies are not shown")
		}
	}
	_, _, page := gateway(t, server, "/", headers)
	for _, want := range []string{"簽章驗證通過", "陳愛麗", "website:editor", "x-auth-request-groups", "#213c2e", "https://portal.test/avatar.png"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, "<script") || strings.Contains(page, "<link") {
		t.Error("the page must not load anything external")
	}
}

func TestUnsignedRequestsSayNoSignatureYet(t *testing.T) {
	portal := newFakePortal(t)
	server := &Server{Verifier: NewVerifier(portal.srv.URL, portal.srv.Client())}
	headers := map[string]string{"X-Auth-Request-User": "u-1", "X-Auth-Request-Email": "alice@hsulab.test", "X-Auth-Request-Name": "Alice%20Chen"}
	r := report(t, func() string { _, _, body := gateway(t, server, "/api/whoami", headers); return body }())
	if r.Signature.Status != "absent" || r.Identity.Source != "headers" || r.Identity.Name != "Alice Chen" {
		t.Fatalf("report: %+v", r)
	}
	_, _, page := gateway(t, server, "/", headers)
	if !strings.Contains(page, "尚未提供簽章") || strings.Contains(page, "驗證失敗") {
		t.Fatalf("page must say the signature is not provided yet")
	}
	if portal.fetches != 0 {
		t.Fatal("no signature, no key fetch")
	}
}

func TestRejectedSignatures(t *testing.T) {
	portal := newFakePortal(t)
	verifier := NewVerifier(portal.srv.URL, portal.srv.Client())
	server := &Server{Verifier: verifier}
	server.SetAudience("nb.int.hsulab.test")
	check := func(name, token, code string) {
		t.Helper()
		_, _, body := gateway(t, server, "/api/whoami", map[string]string{"X-HsuLab-Identity": token})
		r := report(t, body)
		if r.Signature.Status != "failed" || r.Signature.Failure == nil || r.Signature.Failure.Code != code {
			t.Errorf("%s: want %s, got %+v", name, code, r.Signature)
		}
		if r.Identity.Source == "signature" {
			t.Errorf("%s: an unverified signature must not supply the identity", name)
		}
	}
	claims := portal.claims("nb.int.hsulab.test")
	other := portal.claims("other.int.hsulab.test")
	expired := portal.claims("nb.int.hsulab.test")
	expired["exp"] = time.Now().Add(-5 * time.Minute).Unix()
	foreign := portal.claims("nb.int.hsulab.test")
	foreign["iss"] = "https://evil.test"
	check("audience", portal.sign(t, "ES256", "ec-1", other), "wrong_audience")
	check("expired", portal.sign(t, "ES256", "ec-1", expired), "expired")
	check("issuer", portal.sign(t, "ES256", "ec-1", foreign), "wrong_issuer")
	good := portal.sign(t, "ES256", "ec-1", claims)
	check("tampered", good[:len(good)-4]+"AAAA", "bad_signature")
	check("alg", strings.Replace(good, strings.Split(good, ".")[0], b64.EncodeToString([]byte(`{"alg":"HS256","kid":"ec-1"}`)), 1), "unsupported_alg")
	check("malformed", "not-a-jws", "malformed")

	// A new key ID makes the verifier fetch the keys again (after a short pause).
	fetched := portal.fetches
	check("unknown key", portal.sign(t, "EdDSA", "ed-2", claims), "unknown_key")
	portal.rotate()
	verifier.Now = func() time.Time { return time.Now().Add(time.Minute) }
	verifier.Skew = 2 * time.Minute
	_, _, body := gateway(t, server, "/api/whoami", map[string]string{"X-HsuLab-Identity": portal.sign(t, "EdDSA", "ed-2", claims)})
	if r := report(t, body); r.Signature.Status != "verified" || r.Signature.Algorithm != "EdDSA" {
		t.Fatalf("rotated EdDSA key: %+v", r.Signature)
	}
	if portal.fetches <= fetched {
		t.Fatal("an unknown kid must refetch the keys")
	}
	before := portal.fetches
	check("cached", portal.sign(t, "ES256", "ec-1", other), "wrong_audience")
	if portal.fetches != before {
		t.Fatal("known keys come from the cache")
	}
}
