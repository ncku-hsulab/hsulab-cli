package machinecmd

// DEV ONLY. The local e2e harness changes a machine's signed policy (services, SSH, grants) with the
// CLI device key, because the CLI has no command for it and the e2e stack has no passkey. It runs only
// when E2E_POLICY_MACHINE is set. The document is the server's draft with the listed sections replaced,
// signed by the signed-in device key with its chain proof, as PROTOCOL.md 3.3 describes.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// policyPatchKeys are the policy sections the harness may replace. Everything else keeps the draft's value.
var policyPatchKeys = map[string]bool{"services": true, "ssh": true, "grants": true, "adminsAllowed": true}

func TestE2EUploadPolicy(t *testing.T) {
	machine := os.Getenv("E2E_POLICY_MACHINE")
	if machine == "" {
		t.Skip("E2E_POLICY_MACHINE is not set")
	}
	ctx := context.Background()
	f := e2eFactory()
	api, err := newConnect(f)
	if err != nil {
		t.Fatal(err)
	}
	key, err := enrollmentKey(f)
	if err != nil {
		t.Fatal(err)
	}
	id, err := parseID(machine)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := api.GetMachinePolicyDraftWithResponse(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if draft.JSON200 == nil {
		t.Fatalf("draft: %s", apiError(draft.StatusCode(), draft.Body))
	}
	var head struct {
		Version  uint64 `json:"version"`
		PrevHash string `json:"prevHash"`
		Payload  string `json:"payload"`
	}
	if err := json.Unmarshal(draft.Body, &head); err != nil {
		t.Fatal(err)
	}
	payload, err := policy.DecodeBase64URL(head.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var doc policy.MachinePolicy
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatal(err)
	}
	var patch map[string]json.RawMessage
	if err := json.Unmarshal([]byte(os.Getenv("E2E_POLICY_PATCH")), &patch); err != nil {
		t.Fatalf("E2E_POLICY_PATCH: %v", err)
	}
	for name := range patch {
		if !policyPatchKeys[name] {
			t.Fatalf("E2E_POLICY_PATCH may not change %q", name)
		}
	}
	for _, target := range []struct {
		name string
		dst  any
	}{
		{"services", &doc.Services}, {"ssh", &doc.SSH}, {"grants", &doc.Grants}, {"adminsAllowed", &doc.AdminsAllowed},
	} {
		if raw, ok := patch[target.name]; ok {
			if err := json.Unmarshal(raw, target.dst); err != nil {
				t.Fatalf("patch %s: %v", target.name, err)
			}
		}
	}
	doc.Version = head.Version
	doc.PrevHash = head.PrevHash
	doc.IssuedAt = policy.NewTimestamp(time.Now())
	signer, chains, err := chainProof(ctx, api, key)
	if err != nil {
		t.Fatal(err)
	}
	if doc.OwnerUserID != signer.UserID {
		t.Logf("signer %s is not the owner %s; the server decides whether this is allowed", signer.UserID, doc.OwnerUserID)
	}
	env, err := key.Sign(doc)
	if err != nil {
		t.Fatal(err)
	}
	env.Chains = chains
	canon, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := api.UploadMachinePolicyWithBodyWithResponse(ctx, id, "application/json", bytes.NewReader(canon))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode() != http.StatusCreated {
		t.Fatalf("upload policy version %d: %s", doc.Version, apiError(resp.StatusCode(), resp.Body))
	}
	t.Logf("uploaded policy version %d", doc.Version)
}
