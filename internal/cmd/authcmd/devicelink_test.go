package authcmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// These tests run the browser-login device link flow against a fake Portal (passkeys and the Connect token)
// and a fake Connect (the device chain). Nothing is signed by a good authenticator: Connect is the one that
// verifies assertions, and it is faked here.

const pkUserID = "11111111-2222-4333-8444-555555555555"

// fakePasskey is a P-256 passkey with its COSE_Key, base64url as Portal lists it.
type fakePasskey struct {
	credentialID string
	publicKey    string
	keyID        string
}

func newFakePasskey(t *testing.T, credential string) fakePasskey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:65]})
	if err != nil {
		t.Fatal(err)
	}
	return fakePasskey{
		credentialID: policy.EncodeBase64URL([]byte(credential)),
		publicKey:    policy.EncodeBase64URL(cose),
		keyID:        policy.KeyIDFor(cose),
	}
}

// fakeConnect serves GET and POST /api/v1/device-keys. items is the chain it reports; posts records the bodies.
type fakeConnect struct {
	mu    sync.Mutex
	items []map[string]any
	posts []map[string]any
	paths []string
	reply int
}

func (c *fakeConnect) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.paths = append(c.paths, r.Method+" "+r.URL.Path)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/device-keys":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"userId": pkUserID, "chainRootKeyId": "", "items": c.items})
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/device-keys":
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		c.posts = append(c.posts, body)
		status := c.reply
		if status == 0 {
			status = http.StatusCreated
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"id":"00000000-0000-4000-8000-000000000001","kind":"CLI","label":"laptop","chainSeq":1,"publicKey":"","createdAt":"2026-11-30T00:00:00Z"}`))
	default:
		http.NotFound(w, r)
	}
}

// fakePortal serves the passkey list and the Connect token.
func fakePortal(passkeys []fakePasskey) http.Handler {
	listed := make([]map[string]string, 0, len(passkeys))
	for _, p := range passkeys {
		listed = append(listed, map[string]string{"credentialId": p.credentialID, "publicKey": p.publicKey})
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/me/passkeys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(listed)
	})
	mux.HandleFunc("POST /api/v1/me/connect-token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "connect-token", "expires_in": 300})
	})
	return mux
}

// pkFlow is a signed-in CLI with a fake Portal and a fake Connect.
type pkFlow struct {
	env     *cmdtest.Env
	connect *fakeConnect
	portal  string
}

func newPKFlow(t *testing.T, passkeys []fakePasskey, items []map[string]any) pkFlow {
	t.Helper()
	connect := &fakeConnect{items: items}
	connectSrv := httptest.NewServer(connect)
	t.Cleanup(connectSrv.Close)
	t.Setenv("HSULAB_CONNECT", connectSrv.URL+"/api/v1")
	env := cmdtest.New(t, fakePortal(passkeys), nil)
	mgr, err := env.Factory.Auth()
	if err != nil {
		t.Fatal(err)
	}
	return pkFlow{env: env, connect: connect, portal: mgr.Portal}
}

// signedLink builds the browser sign-in's device link grant: a canonical chainSeq-1 link adding this
// computer's key, with a passkey assertion (fake bytes; Connect would verify it).
func signedLink(t *testing.T, flow pkFlow, passkey fakePasskey, prev string) *auth.DeviceLinkGrant {
	t.Helper()
	key, err := devicekey.Load(flow.portal)
	if err != nil {
		t.Fatal(err)
	}
	payload, reason, err := buildDeviceLink(pkUserID, 1, prev, key, "laptop")
	if err != nil || reason != "" {
		t.Fatalf("build link: %v %q", err, reason)
	}
	sig, err := json.Marshal(map[string]any{
		"type": "webauthn", "keyId": passkey.keyID,
		"authenticatorData": "AAAA", "clientDataJSON": "BBBB", "signature": "CCCC",
	})
	if err != nil {
		t.Fatal(err)
	}
	return &auth.DeviceLinkGrant{Payload: payload, Signature: sig}
}

// TestPasskeyRootPostsTheMatchingPasskey: on an empty chain the link is posted as {passkeyRoot, link}, and
// the passkey is the one whose key ID is the signature's keyId, not the first listed.
func TestPasskeyRootPostsTheMatchingPasskey(t *testing.T) {
	decoy := newFakePasskey(t, "decoy-credential")
	good := newFakePasskey(t, "good-credential")
	flow := newPKFlow(t, []fakePasskey{decoy, good}, nil)
	grant := signedLink(t, flow, good, "")

	if err := publishDeviceLink(context.Background(), flow.env.Factory, grant, "laptop"); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if len(flow.connect.posts) != 1 {
		t.Fatalf("%d POSTs, want 1 (paths %v)", len(flow.connect.posts), flow.connect.paths)
	}
	body := flow.connect.posts[0]
	root, _ := body["passkeyRoot"].(map[string]any)
	if root == nil {
		t.Fatalf("body has no passkeyRoot: %v", body)
	}
	if root["credentialId"] != good.credentialID || root["publicKey"] != good.publicKey {
		t.Fatalf("passkeyRoot %v, want the good passkey", root)
	}
	if _, bad := body["kind"]; bad {
		t.Fatalf("a passkey root body must not carry kind: %v", body)
	}
	link, _ := body["link"].(map[string]any)
	if link == nil || link["payload"] != grant.Payload {
		t.Fatalf("link %v, want the signed payload", link)
	}
	sigs, _ := link["signatures"].([]any)
	if len(sigs) != 1 {
		t.Fatalf("signatures %v, want the one passkey signature", sigs)
	}
	if got, _ := sigs[0].(map[string]any); got["keyId"] != good.keyID {
		t.Fatalf("signature keyId %v, want %s", got["keyId"], good.keyID)
	}
}

// TestLinkForExistingChainIsPostedAsBefore: when the chain already has entries, the link is a normal CLI entry.
func TestLinkForExistingChainIsPostedAsBefore(t *testing.T) {
	good := newFakePasskey(t, "good-credential")
	existing := []map[string]any{{"id": "00000000-0000-4000-8000-0000000000aa", "kind": "PASSKEY", "chainSeq": 0, "publicKey": good.publicKey}}
	flow := newPKFlow(t, []fakePasskey{good}, existing)
	grant := signedLink(t, flow, good, "")

	if err := publishDeviceLink(context.Background(), flow.env.Factory, grant, "laptop"); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if len(flow.connect.posts) != 1 {
		t.Fatalf("%d POSTs, want 1", len(flow.connect.posts))
	}
	body := flow.connect.posts[0]
	if body["kind"] != "CLI" || body["label"] != "laptop" || body["publicKey"] == nil {
		t.Fatalf("normal link body %v", body)
	}
	if _, bad := body["passkeyRoot"]; bad {
		t.Fatalf("a chain that exists must not send passkeyRoot: %v", body)
	}
}

// TestUnlistedPasskeyIsNotPosted: a signature whose key is not one of the person's passkeys stores nothing.
func TestUnlistedPasskeyIsNotPosted(t *testing.T) {
	listed := newFakePasskey(t, "listed")
	stranger := newFakePasskey(t, "stranger")
	flow := newPKFlow(t, []fakePasskey{listed}, nil)
	grant := signedLink(t, flow, stranger, "")

	err := publishDeviceLink(context.Background(), flow.env.Factory, grant, "laptop")
	var cliErr *clierr.Error
	if !errors.As(err, &cliErr) || cliErr.Code != "passkey_not_listed" {
		t.Fatalf("error %v, want passkey_not_listed", err)
	}
	if len(flow.connect.posts) != 0 {
		t.Fatalf("%d POSTs, want none", len(flow.connect.posts))
	}
}

// TestEmptyChainLinkRequestNeedsAPasskey: an empty chain gets a link (chainSeq 1, empty prevHash) only for an
// account with a passkey. Otherwise no link is requested and the reason says this computer becomes the root.
func TestEmptyChainLinkRequestNeedsAPasskey(t *testing.T) {
	ctx := context.Background()
	good := newFakePasskey(t, "good-credential")

	withPasskey := newPKFlow(t, []fakePasskey{good}, nil)
	key, err := devicekey.Load(withPasskey.portal)
	if err != nil {
		t.Fatal(err)
	}
	payload, reason, err := deviceLinkRequest(ctx, withPasskey.env.Factory, key, "laptop")
	if err != nil || reason != "" || payload == "" {
		t.Fatalf("with a passkey: payload %q reason %q err %v", payload, reason, err)
	}
	raw, err := policy.DecodeBase64URL(payload)
	if err != nil {
		t.Fatal(err)
	}
	var link policy.DeviceLink
	if err := json.Unmarshal(raw, &link); err != nil {
		t.Fatal(err)
	}
	if link.ChainSeq != 1 || link.PrevHash != "" || link.UserID != pkUserID {
		t.Fatalf("link seq %d prev %q user %s", link.ChainSeq, link.PrevHash, link.UserID)
	}

	withoutPasskey := newPKFlow(t, nil, nil)
	key2, err := devicekey.Load(withoutPasskey.portal)
	if err != nil {
		t.Fatal(err)
	}
	payload, reason, err = deviceLinkRequest(ctx, withoutPasskey.env.Factory, key2, "laptop")
	if err != nil || payload != "" || !strings.Contains(reason, "chain root") {
		t.Fatalf("without a passkey: payload %q reason %q err %v", payload, reason, err)
	}
}

// TestPasskeyRootExplanations: a device-code sign-in keeps the explanation it had; a browser sign-in that did not
// add the computer says to approve the link on the sign-in page.
func TestPasskeyRootExplanations(t *testing.T) {
	refused := &rootRefused{Code: "passkey_root_required", Status: http.StatusForbidden}
	for _, tc := range []struct {
		name    string
		browser bool
		want    string
	}{
		{"device code points to hsulab device link", false, "hsulab device link"},
		{"browser points to hsulab device link", true, "hsulab device link"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			streams, _, _, errOut := iostreams.Test()
			explainRootOutcome(streams, 0, refused)
			if !strings.Contains(errOut.String(), tc.want) {
				t.Fatalf("status %q, want it to contain %q", errOut.String(), tc.want)
			}
		})
	}
}
