package authcmd

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// TestConnectKeyGolden pins the wire encoding. The expected value was computed independently (Python: the
// canonical JSON with sorted keys, then unpadded base64url), not with this code.
func TestConnectKeyGolden(t *testing.T) {
	pub := make([]byte, 32)
	noise := make([]byte, 32)
	for i := range pub {
		pub[i] = 1
		noise[i] = 2
	}
	got, err := connectKeyFor(pub, noise, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	const want = "eyJsYWJlbCI6ImxhcHRvcCIsIm5vaXNlS2V5IjoiQWdJQ0FnSUNBZ0lDQWdJQ0FnSUNBZ0lDQWdJQ0FnSUNBZ0lDQWdJQ0FnSSIsInB1YmxpY0tleSI6IkFRRUJBUUVCQVFFQkFRRUJBUUVCQVFFQkFRRUJBUUVCQVFFQkFRRUJBUUUifQ"
	if got != want {
		t.Fatalf("connect_key = %q\nwant       %q", got, want)
	}
}

func TestConnectKeyRejectsBadInput(t *testing.T) {
	pub := make([]byte, 32)
	for _, label := range []string{"", strings.Repeat("a", 81), "a\nb", "a\u200bb"} {
		if _, err := connectKeyFor(pub, pub, label); err == nil {
			t.Errorf("label %q must be refused", label)
		}
	}
	if _, err := connectKeyFor(pub[:31], pub, "laptop"); err == nil {
		t.Error("a short key must be refused")
	}
	if _, err := connectKeyFor(pub, pub, strings.Repeat("a", 80)); err != nil {
		t.Errorf("an 80-character label is allowed: %v", err)
	}
}

// signedLink builds the link 1 that Portal would return for key, with a passkey root.
func signedLink(t *testing.T, key *devicekey.Key, label string) *auth.DeviceLinkGrant {
	t.Helper()
	pinned, err := key.Pinned()
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: "0b000000-0000-4000-8000-00000000000b", ChainSeq: 1, PrevHash: "",
		NewKey: pinned.Ref(label), NoiseKey: policy.EncodeBase64URL(key.X25519Public()), Label: label,
	}
	raw, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	return &auth.DeviceLinkGrant{
		Payload:     policy.EncodeBase64URL(raw),
		Signature:   json.RawMessage(`{"type":"webauthn","keyId":"sha256:00","authenticatorData":"AA","clientDataJSON":"AA","signature":"AA"}`),
		PasskeyRoot: &auth.PasskeyRoot{CredentialID: "Y3JlZA", PublicKey: "Y29zZQ"},
	}
}

// testKey is this computer's key for the test Portal. The file store keeps tests off the OS keychain, and a
// key is per Portal, so another portal gives another key.
func testKey(t *testing.T) *devicekey.Key {
	t.Helper()
	return testKeyFor(t, "https://portal.hsulab.net")
}

func testKeyFor(t *testing.T, portal string) *devicekey.Key {
	t.Helper()
	t.Setenv("HSULAB_CREDENTIAL_STORE", "file")
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	key, err := devicekey.Load(portal)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// fakeDeviceKeys records POST /api/v1/device-keys bodies and answers with status.
func fakeDeviceKeys(t *testing.T, status int) (*connectapi.ClientWithResponses, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var bodies []string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/device-keys", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(raw))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	client, err := connectapi.NewClientWithResponses(srv.URL + "/api/v1")
	if err != nil {
		t.Fatal(err)
	}
	return client, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), bodies...)
	}
}

func TestPasskeyRootSuccessPostsTheRootAndSaysSo(t *testing.T) {
	key := testKey(t)
	grant := signedLink(t, key, "laptop")
	client, bodies := fakeDeviceKeys(t, http.StatusCreated)
	s, _, _, errOut := iostreams.Test()
	if err := finishPasskeyRoot(context.Background(), s, client, grant, key, "laptop"); err != nil {
		t.Fatal(err)
	}
	got := bodies()
	if len(got) != 1 {
		t.Fatalf("%d POSTs, want 1", len(got))
	}
	var body struct {
		PasskeyRoot struct {
			CredentialID string `json:"credentialId"`
		} `json:"passkeyRoot"`
		Link struct {
			Payload    string            `json:"payload"`
			Signatures []json.RawMessage `json:"signatures"`
		} `json:"link"`
	}
	if err := json.Unmarshal([]byte(got[0]), &body); err != nil {
		t.Fatal(err)
	}
	if body.PasskeyRoot.CredentialID != "Y3JlZA" || body.Link.Payload != grant.Payload || len(body.Link.Signatures) != 1 {
		t.Fatalf("body %s", got[0])
	}
	if !strings.Contains(errOut.String(), msg.T("passkey_device_added")) {
		t.Errorf("status %q does not carry the success message", errOut.String())
	}
}

func TestPasskeyRootRefusesAMismatchedPayload(t *testing.T) {
	key := testKey(t)
	other := testKeyFor(t, "https://other.example") // another key's link: the public key does not match this computer
	grant := signedLink(t, other, "laptop")
	client, bodies := fakeDeviceKeys(t, http.StatusCreated)
	s, _, _, errOut := iostreams.Test()
	err := finishPasskeyRoot(context.Background(), s, client, grant, key, "laptop")
	if err == nil || !strings.Contains(err.Error(), "another public key") {
		t.Fatalf("got %v, want a refusal for the other key", err)
	}
	if n := len(bodies()); n != 0 {
		t.Fatalf("a refused link must not be posted (%d POSTs)", n)
	}
	if errOut.Len() != 0 {
		t.Errorf("a refusal prints nothing: %q", errOut.String())
	}
}

func TestPasskeyRootChainExistsFallsBackQuietly(t *testing.T) {
	key := testKey(t)
	grant := signedLink(t, key, "laptop")
	client, bodies := fakeDeviceKeys(t, http.StatusConflict)
	s, _, _, errOut := iostreams.Test()
	if err := finishPasskeyRoot(context.Background(), s, client, grant, key, "laptop"); err == nil {
		t.Fatal("a refused POST must return an error so the caller falls back")
	}
	if len(bodies()) != 1 || errOut.Len() != 0 {
		t.Fatalf("POSTs %d, status %q: the fallback must be quiet", len(bodies()), errOut.String())
	}
}

func TestPasskeyRootNeedsAPasskeyRoot(t *testing.T) {
	key := testKey(t)
	grant := signedLink(t, key, "laptop")
	grant.PasskeyRoot = nil
	if _, err := verifyPasskeyRootGrant(grant, key, "laptop"); err == nil {
		t.Fatal("a link without a passkey root is not a passkey root: the pending-link flow handles it")
	}
}

// TestFingerprintGolden pins the fingerprint the browser shows. The expected value was computed independently
// (Python: sha256 of 32 bytes of 0x01, the first 16 hex characters, grouped by four).
func TestFingerprintGolden(t *testing.T) {
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = 1
	}
	if got := fingerprintFor(pub); got != "72cd 6e84 22c4 07fb" {
		t.Fatalf("fingerprint %q", got)
	}
}

func TestD6FallbackLineNamesTheReasonInOneLine(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"chain exists", &clierr.Error{Code: "chain_exists", Message: "a chain exists"}, "已開啟簽署"},
		{"origin", &clierr.Error{Code: "passkey_assertion_failed", Message: "clientData origin does not match"}, "來源不符"},
		{"key mismatch", errors.New("the link names another public key"), "金鑰不符"},
		{"link shape", errors.New("the link is not link 1 of a new chain"), "連結格式不符"},
		{"unknown", errors.New("something else"), "未知原因"},
	}
	for _, c := range cases {
		want := "登入時的授權沒有成功（" + c.want + "），改在核准頁面再確認一次。"
		if got := d6FallbackLine(c.err); got != want {
			t.Errorf("%s: got %q, want %q", c.name, got, want)
		}
	}
}

// TestPasskeyRootChainExistsReportsTheCodeForTheFallback drives the real refusal path: Connect answers 409 with
// its code, the error keeps that code for debug output, and the fallback line uses the short reason.
func TestPasskeyRootChainExistsReportsTheCodeForTheFallback(t *testing.T) {
	key := testKey(t)
	grant := signedLink(t, key, "laptop")
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/device-keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"code":"chain_exists","title":"conflict","detail":"the chain already has keys"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	client, err := connectapi.NewClientWithResponses(srv.URL + "/api/v1")
	if err != nil {
		t.Fatal(err)
	}
	s, _, _, errOut := iostreams.Test()
	err = finishPasskeyRoot(context.Background(), s, client, grant, key, "laptop")
	if err == nil {
		t.Fatal("a refused root must return an error")
	}
	var ce *clierr.Error
	if !errors.As(err, &ce) || ce.Code != "chain_exists" {
		t.Fatalf("the raw code must be kept for debug output: %v", err)
	}
	if line := d6FallbackLine(err); line != "登入時的授權沒有成功（已開啟簽署），改在核准頁面再確認一次。" {
		t.Fatalf("line %q", line)
	}
	if errOut.Len() != 0 {
		t.Errorf("the refusal itself prints nothing: %q", errOut.String())
	}
}
