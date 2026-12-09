package sshcmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

// Every POST /ssh/certificates names the device key the certificate is bound to (deviceKeyId, the key's row ID).
// Connect refuses a request without it with 422 device_key_required (PROTOCOL.md 12.22).
func TestSignCertSendsDeviceKeyID(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const rowID = "00000000-0000-4000-8000-000000000042"
	const machineID = "11111111-2222-4333-8444-555555555555"
	var body map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/device-keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"userId": machineID, "chainRootKeyId": "root", "items": []map[string]any{{
			"id": rowID, "kind": "CLI", "label": "laptop", "chainSeq": 1, "publicKey": policy.EncodeBase64URL(pub),
			"createdAt": time.Now().UTC(),
		}}})
	})
	mux.HandleFunc("POST /api/v1/ssh/certificates", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		if body["deviceKeyId"] == nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"certificate": "ssh-ed25519-cert-v01@openssh.com AAAA", "principals": []string{"alice"},
			"validBefore": time.Now().Add(time.Hour).UTC(), "keyId": "u:g:" + policy.KeyIDFor(pub),
		})
	})
	connect := httptest.NewServer(mux)
	t.Cleanup(connect.Close)
	t.Setenv("HSULAB_CONNECT", connect.URL+"/api/v1")
	t.Setenv("HSULAB_CONFIG_DIR", t.TempDir())
	portal := http.NewServeMux()
	portal.HandleFunc("POST /api/v1/me/connect-token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "connect-token", "expires_in": 300})
	})
	env := cmdtest.New(t, portal, nil)

	cert, err := connectRemote{f: env.Factory}.SignCert(context.Background(), machineID, "ssh-ed25519 AAAA", policy.KeyIDFor(pub), "")
	if err != nil {
		t.Fatal(err)
	}
	if body["deviceKeyId"] != rowID || cert.Line == "" {
		t.Fatalf("request %v, certificate %+v", body, cert)
	}
	if _, sent := body["account"]; sent {
		t.Fatalf("an account was sent without one asked for: %v", body)
	}
	// A login names its account, so the certificate carries that one login (PROTOCOL.md 12.28).
	if _, err := (connectRemote{f: env.Factory}).SignCert(context.Background(), machineID, "ssh-ed25519 AAAA", policy.KeyIDFor(pub), "root"); err != nil {
		t.Fatal(err)
	}
	if body["account"] != "root" {
		t.Fatalf("request %v, want account root", body)
	}
}
