package devicecmd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
)

const testUser = "11111111-2222-4333-8444-555555555555"

// fakeConnect serves the pending-link routes. statuses is the sequence of GET answers; posts records POST bodies.
type fakeConnect struct {
	mu       sync.Mutex
	statuses []map[string]any
	posts    []map[string]any
	linkPath string
	// chainKeys are the public keys in the person's chain, served by GET /device-keys.
	chainKeys []string
	// revokedKeys are the public keys that were revoked. They stay in the chain.
	revokedKeys [][]byte
	// rateLimited makes every code lookup answer 429.
	rateLimited bool
}

func (c *fakeConnect) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/device-keys/pending", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		pub, _ := policy.DecodeBase64URL(body["publicKey"].(string))
		c.mu.Lock()
		c.posts = append(c.posts, body)
		c.mu.Unlock()
		writeJSON(w, http.StatusCreated, map[string]any{
			"code": "ABCDE-FGHJK", "words": wordlist.Fingerprint(pub), "expiresAt": time.Now().Add(10 * time.Minute),
		})
	})
	mux.HandleFunc("GET /api/v1/device-keys", func(w http.ResponseWriter, _ *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		items := []map[string]any{}
		for _, k := range c.chainKeys {
			items = append(items, map[string]any{"publicKey": k, "chainSeq": 0})
		}
		retired := []string{}
		for _, k := range c.revokedKeys {
			items = append(items, map[string]any{"publicKey": policy.EncodeBase64URL(k), "chainSeq": 1, "revokedAt": time.Now()})
			retired = append(retired, policy.KeyIDFor(k))
		}
		writeJSON(w, http.StatusOK, map[string]any{"userId": testUser, "chainRootKeyId": "root", "items": items, "retiredKeyIds": retired})
	})
	mux.HandleFunc("GET /api/v1/device-link-requests/{code}", func(w http.ResponseWriter, _ *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.rateLimited {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"code": "rate_limited", "title": "Too Many Requests"})
			return
		}
		if len(c.statuses) == 0 {
			t.Errorf("unexpected status poll")
			writeJSON(w, http.StatusInternalServerError, map[string]any{})
			return
		}
		next := c.statuses[0]
		if len(c.statuses) > 1 {
			c.statuses = c.statuses[1:]
		}
		writeJSON(w, http.StatusOK, next)
	})
	mux.HandleFunc("POST /api/v1/device-keys/pending/{code}/link", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		c.mu.Lock()
		c.posts = append(c.posts, body)
		c.linkPath = r.URL.Path
		c.mu.Unlock()
		writeJSON(w, http.StatusCreated, map[string]any{"id": "00000000-0000-4000-8000-000000000002", "kind": "CLI"})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// setup starts a signed-in CLI with the fake Connect and a fake Portal that mints Connect tokens.
func setup(t *testing.T, c *fakeConnect) *cmdtest.Env {
	t.Helper()
	// By default the chain already exists without this computer, so a link is requested in the browser.
	if c.chainKeys == nil {
		c.chainKeys = []string{"someone-elses-key"}
	}
	connect := httptest.NewServer(c.handler(t))
	t.Cleanup(connect.Close)
	t.Setenv("HSULAB_CONNECT", connect.URL+"/api/v1")
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	portal := http.NewServeMux()
	portal.HandleFunc("POST /api/v1/me/connect-token", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"access_token": "connect-token", "expires_in": 300})
	})
	pollInterval = time.Millisecond
	return cmdtest.New(t, portal, nil)
}

func TestLinkCreatesRequestWaitsForTheSignature(t *testing.T) {
	c := &fakeConnect{statuses: []map[string]any{
		{"code": "ABCDE-FGHJK", "status": "PENDING", "label": "laptop", "words": []string{}, "publicKey": "", "expiresAt": time.Now()},
		{"code": "ABCDE-FGHJK", "status": "LINKED", "label": "laptop", "words": []string{}, "publicKey": "", "expiresAt": time.Now()},
	}}
	env := setup(t, c)
	var opened []string
	env.Factory.Browser = func(url string) error {
		opened = append(opened, url)
		return nil
	}
	if err := env.Run(NewCmd, "link", "--device-name", "laptop"); err != nil {
		t.Fatalf("link: %v\n%s", err, env.ErrOut)
	}
	if len(c.posts) != 1 || c.posts[0]["label"] != "laptop" {
		t.Fatalf("POST bodies %v", c.posts)
	}
	mgr, _ := env.Factory.Auth()
	if len(opened) != 1 || opened[0] != mgr.Portal+"/security/devices/link/ABCDE-FGHJK" {
		t.Fatalf("opened %v", opened)
	}
	key, err := devicekey.Load(mgr.Portal)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(env.ErrOut.String(), strings.Join(wordlist.Fingerprint(key.Ed25519Public()), " ")) {
		t.Fatalf("words not printed:\n%s", env.ErrOut)
	}
	for _, want := range []string{"讓這台電腦也能管理你的 Connect 機器", "1 · 登入帳號", "2 · 授權這台電腦", "Portal 無法代你核准", "現在可以管理你的 Connect 機器了"} {
		if !strings.Contains(env.ErrOut.String(), want) {
			t.Fatalf("missing %q:\n%s", want, env.ErrOut)
		}
	}
	if strings.Count(env.ErrOut.String(), "登入只證明你是誰") != 1 {
		t.Fatalf("the reason is explained once:\n%s", env.ErrOut)
	}
}

// A computer whose key was revoked asks for the approval of a new key, right after a sign-in too, where the browser still
// has the old key and cannot continue by itself.
func TestLinkReplacesARevokedKey(t *testing.T) {
	c := &fakeConnect{statuses: []map[string]any{{"code": "ABCDE-FGHJK", "status": "LINKED", "label": "laptop", "words": []string{}, "publicKey": "", "expiresAt": time.Now()}}}
	env := setup(t, c)
	var opened []string
	env.Factory.Browser = func(url string) error { opened = append(opened, url); return nil }
	mgr, err := env.Factory.Auth()
	if err != nil {
		t.Fatal(err)
	}
	load := func() []byte {
		t.Helper()
		key, err := devicekey.Load(mgr.Portal)
		if err != nil {
			t.Fatal(err)
		}
		return key.Ed25519Public()
	}
	old := load()
	c.revokedKeys = [][]byte{old}
	if err := EnsureChain(t.Context(), env.Factory, Session{HandOff: true}, "laptop", false); err != nil {
		t.Fatalf("%v\n%s", err, env.ErrOut)
	}
	renewed := load()
	if bytes.Equal(old, renewed) || len(c.posts) != 1 || c.posts[0]["publicKey"] != policy.EncodeBase64URL(renewed) {
		t.Fatalf("the approval is not for a new key: %v", c.posts)
	}
	if len(opened) != 1 {
		t.Fatalf("opened %v, want the approval page of the new key", opened)
	}
	// The next run finds the new key in the chain and leaves it.
	c.chainKeys = append(c.chainKeys, policy.EncodeBase64URL(renewed))
	if err := EnsureChain(t.Context(), env.Factory, Session{}, "laptop", false); err != nil || !bytes.Equal(renewed, load()) || len(c.posts) != 1 {
		t.Fatal("an approved key was replaced", err, c.posts)
	}
}

func TestLinkReportsAnExpiredCode(t *testing.T) {
	c := &fakeConnect{statuses: []map[string]any{{"code": "ABCDE-FGHJK", "status": "EXPIRED", "label": "laptop", "words": []string{}, "publicKey": "", "expiresAt": time.Now()}}}
	env := setup(t, c)
	env.Factory.Browser = func(string) error { return nil }
	err := env.Run(NewCmd, "link", "--no-browser", "--device-name", "laptop")
	if err == nil || err.Code != "request_expired" {
		t.Fatalf("error %v, want request_expired", err)
	}
}

// TestApproveSignsTheDraftAfterConfirmation: the approving key signs the server's draft bytes, and nothing else.
func TestApproveSignsTheDraftAfterConfirmation(t *testing.T) {
	newPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	noise := policy.EncodeBase64URL(make([]byte, 32))
	c := &fakeConnect{}
	env := setup(t, c)
	mgr, _ := env.Factory.Auth()
	approver, err := devicekey.Load(mgr.Portal)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := approver.Pinned()
	if err != nil {
		t.Fatal(err)
	}
	// The draft names the approver's chain head: its root link is seq 0, so the new link is seq 1.
	payload, err := jcs.Marshal(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: testUser, ChainSeq: 1, PrevHash: policy.HashBase64URL([]byte("head")),
		NewKey:   policy.SignerRef{KeyID: policy.KeyIDFor(newPub), Type: policy.KeyTypeEd25519, PublicKey: policy.EncodeBase64URL(newPub), Label: "phone"},
		NoiseKey: noise, Label: "phone",
	})
	if err != nil {
		t.Fatal(err)
	}
	c.chainKeys = []string{policy.EncodeBase64URL(approver.Ed25519Public())}
	c.statuses = []map[string]any{{
		"code": "ABCDE-FGHJK", "status": "PENDING", "label": "phone", "words": wordlist.Fingerprint(newPub),
		"publicKey": policy.EncodeBase64URL(newPub), "expiresAt": time.Now(),
		"draft": map[string]any{
			"userId": testUser, "chainSeq": 1, "prevHash": "x", "emptyChain": false,
			"payload": policy.EncodeBase64URL(payload), "challenge": policy.HashBase64URL(payload),
		},
	}}
	if err := env.Run(NewCmd, "approve", "ABCDE-FGHJK", "--yes"); err != nil {
		t.Fatalf("approve: %v\n%s", err, env.ErrOut)
	}
	if len(c.posts) != 1 {
		t.Fatalf("%d POSTs", len(c.posts))
	}
	link, _ := c.posts[0]["link"].(map[string]any)
	if link["payload"] != policy.EncodeBase64URL(payload) {
		t.Fatalf("signed payload differs from the draft")
	}
	sigs, _ := link["signatures"].([]any)
	if len(sigs) != 1 {
		t.Fatalf("signatures %v", sigs)
	}
	raw, _ := json.Marshal(link)
	var got policy.Envelope
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if _, err := (policy.Verifier{}).VerifyEnvelope(got, []policy.PinnedKey{pinned}); err != nil {
		t.Fatalf("approver signature does not verify: %v", err)
	}
	if c.linkPath != "/api/v1/device-keys/pending/ABCDEFGHJK/link" {
		t.Fatalf("posted to %s", c.linkPath)
	}
}

// TestApproveRefusesAnotherKeysDraft: a draft that names another key is never signed.
func TestApproveRefusesAnotherKeysDraft(t *testing.T) {
	newPub, _, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	noise := policy.EncodeBase64URL(make([]byte, 32))
	c := &fakeConnect{}
	env := setup(t, c)
	// This computer is already in the chain, so approve goes straight to the draft check.
	if mgr, err := env.Factory.Auth(); err == nil {
		if approver, err := devicekey.Load(mgr.Portal); err == nil {
			c.chainKeys = []string{policy.EncodeBase64URL(approver.Ed25519Public())}
		}
	}
	payload, _ := jcs.Marshal(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: testUser, ChainSeq: 1, PrevHash: "x",
		NewKey:   policy.SignerRef{KeyID: policy.KeyIDFor(other), Type: policy.KeyTypeEd25519, PublicKey: policy.EncodeBase64URL(other), Label: "phone"},
		NoiseKey: noise, Label: "phone",
	})
	c.statuses = []map[string]any{{
		"code": "ABCDE-FGHJK", "status": "PENDING", "label": "phone", "words": wordlist.Fingerprint(newPub),
		"publicKey": policy.EncodeBase64URL(newPub), "expiresAt": time.Now(),
		"draft": map[string]any{
			"userId": testUser, "chainSeq": 1, "prevHash": "x", "emptyChain": false,
			"payload": policy.EncodeBase64URL(payload), "challenge": "",
		},
	}}
	if err := env.Run(NewCmd, "approve", "ABCDE-FGHJK", "--yes"); err == nil {
		t.Fatal("approve signed a draft for another key")
	}
	if len(c.posts) != 0 {
		t.Fatalf("%d POSTs, want none", len(c.posts))
	}
}

// A code lookup over Connect's limit (10 misses a minute, PROTOCOL.md 12.21 F10) is one short line.
func TestApproveRateLimitedIsOneShortLine(t *testing.T) {
	c := &fakeConnect{rateLimited: true}
	env := setup(t, c)
	mgr, _ := env.Factory.Auth()
	approver, err := devicekey.Load(mgr.Portal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approver.Pinned(); err != nil {
		t.Fatal(err)
	}
	c.chainKeys = []string{policy.EncodeBase64URL(approver.Ed25519Public())}
	err = env.Run(NewCmd, "approve", "ABCDE-FGHJK", "--yes")
	var e *clierr.Error
	if !errors.As(err, &e) || e.Exit != clierr.ExitRateLimited || e.Message != "嘗試次數太多，請等一分鐘再試" {
		t.Fatalf("err = %+v", err)
	}
}
