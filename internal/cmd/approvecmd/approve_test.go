package approvecmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
)

const requestID = "7d1f4c52-3a8e-4b6d-9c21-5e0a8f2b9d10"

type fakeConnect struct {
	mu      sync.Mutex
	status  string
	payload []byte
	posted  map[string]any
	denied  bool
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func setup(t *testing.T, c *fakeConnect) *cmdtest.Env {
	t.Helper()
	item := func() map[string]any {
		return map[string]any{
			"id": requestID, "documentKind": "machine-policy", "machineName": "gpu1", "deviceLabel": "Safari · 實驗室電腦",
			"createdAt": time.Now(), "expiresAt": time.Now().Add(5 * time.Minute),
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/signing-requests", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{item()}})
	})
	mux.HandleFunc("GET /api/v1/signing-requests/{id}", func(w http.ResponseWriter, _ *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		out := item()
		out["status"] = c.status
		out["payload"] = policy.EncodeBase64URL(c.payload)
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("POST /api/v1/signing-requests/{id}/signature", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		_ = json.Unmarshal(raw, &c.posted)
		c.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"status": "SIGNED"})
	})
	mux.HandleFunc("POST /api/v1/signing-requests/{id}/deny", func(w http.ResponseWriter, _ *http.Request) {
		c.mu.Lock()
		c.denied = true
		c.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"status": "DENIED"})
	})
	mux.HandleFunc("GET /api/v1/device-keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"userId": "11111111-2222-4333-8444-555555555555", "chainRootKeyId": "sha256:" + strings.Repeat("0", 64),
			"items": []any{map[string]any{"id": "00000000-0000-4000-8000-000000000001", "kind": "CLI", "label": "desktop", "chainSeq": 0, "publicKey": "x", "createdAt": time.Now()}},
			"links": []any{},
		})
	})
	connect := httptest.NewServer(mux)
	t.Cleanup(connect.Close)
	t.Setenv("HSULAB_CONNECT", connect.URL+"/api/v1")
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	t.Setenv("HSULAB_CREDENTIAL_STORE", "file")
	portal := http.NewServeMux()
	portal.HandleFunc("POST /api/v1/me/connect-token", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"access_token": "connect-token", "expires_in": 300})
	})
	return cmdtest.New(t, portal, nil)
}

func TestApproveSignsThePayloadAfterShowingItsWords(t *testing.T) {
	payload, _ := jcs.Marshal(map[string]any{"type": policy.TypeMachinePolicy, "version": 3, "grants": []any{}})
	c := &fakeConnect{status: "PENDING", payload: payload}
	env := setup(t, c)
	if err := env.Run(NewCmd, "7d1f", "--yes"); err != nil {
		t.Fatalf("approve: %v\n%s", err, env.ErrOut)
	}
	if !strings.Contains(env.ErrOut.String(), strings.Join(wordlist.Fingerprint(payload), " ")) {
		t.Fatalf("words not shown:\n%s", env.ErrOut)
	}
	raw, _ := json.Marshal(c.posted["signature"])
	var sig policy.Signature
	if err := json.Unmarshal(raw, &sig); err != nil {
		t.Fatal(err)
	}
	mgr, _ := env.Factory.Auth()
	key, err := devicekey.Load(mgr.Portal)
	if err != nil {
		t.Fatal(err)
	}
	pinned, _ := key.Pinned()
	if err := (policy.Verifier{}).VerifyPayload(payload, []policy.Signature{sig}, []policy.PinnedKey{pinned}); err != nil {
		t.Fatalf("the signature is not this computer's over the payload: %v", err)
	}
	if _, ok := c.posted["chains"]; !ok {
		t.Fatal("no chain proof sent")
	}
}

func TestApproveDenyAndRefusals(t *testing.T) {
	payload, _ := jcs.Marshal(map[string]any{"type": policy.TypeMachinePolicy})
	c := &fakeConnect{status: "PENDING", payload: payload}
	env := setup(t, c)
	if err := env.Run(NewCmd, "--deny"); err != nil {
		t.Fatalf("deny: %v", err)
	}
	if !c.denied || c.posted != nil {
		t.Fatal("deny must refuse and sign nothing")
	}
	c.status = "SIGNED"
	if err := env.Run(NewCmd, requestID, "--yes"); err == nil || err.Code != "request_signed" {
		t.Fatalf("a decided request was offered again: %v", err)
	}
	// A payload that is not canonical JCS is never signed.
	c.status = "PENDING"
	c.payload = []byte(`{"b":1, "a":2}`)
	if err := env.Run(NewCmd, requestID, "--yes"); err == nil {
		t.Fatal("signed a non-canonical payload")
	}
	if c.posted != nil {
		t.Fatal("posted a signature")
	}
}
