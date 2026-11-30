package machinecmd

// DEV ONLY. The local e2e harness (hsulab-connect deploy/local) approves an access request with the CLI
// device key, because the e2e stack has no passkey for the owner. It runs only when E2E_REQUEST_ID is set,
// so `go test` never reaches Connect. Production approval goes through the Portal dashboard.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ncku-hsulab/hsulab-connect/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
)

// TestE2EApproveRequest approves the incoming access request E2E_REQUEST_ID. The signed machine policy adds
// exactly the grant the request describes (its permissions and SSH accounts, for the requester's chain root
// E2E_GRANTEE_ROOT, for four hours), signed by the signed-in CLI device key, as the approval requires.
func TestE2EApproveRequest(t *testing.T) {
	reqID := os.Getenv("E2E_REQUEST_ID")
	if reqID == "" {
		t.Skip("E2E_REQUEST_ID is not set")
	}
	root := os.Getenv("E2E_GRANTEE_ROOT")
	if root == "" {
		t.Fatal("E2E_GRANTEE_ROOT is not set")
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
	list, err := api.ListAccessRequestsWithResponse(ctx, &connectapi.ListAccessRequestsParams{Role: connectapi.ListAccessRequestsParamsRole("incoming")})
	if err != nil {
		t.Fatal(err)
	}
	if list.StatusCode() != http.StatusOK {
		t.Fatalf("list requests: %s", apiError(list.StatusCode(), list.Body))
	}
	var incoming struct {
		Items []struct {
			ID              string   `json:"id"`
			MachineID       string   `json:"machineId"`
			RequesterUserID string   `json:"requesterUserId"`
			Permissions     []string `json:"permissions"`
			SSHAccounts     []string `json:"sshAccounts"`
			DeviceKeyID     string   `json:"deviceKeyId"`
		} `json:"items"`
	}
	if err := json.Unmarshal(list.Body, &incoming); err != nil {
		t.Fatal(err)
	}
	var req *struct {
		ID              string   `json:"id"`
		MachineID       string   `json:"machineId"`
		RequesterUserID string   `json:"requesterUserId"`
		Permissions     []string `json:"permissions"`
		SSHAccounts     []string `json:"sshAccounts"`
		DeviceKeyID     string   `json:"deviceKeyId"`
	}
	for i := range incoming.Items {
		if incoming.Items[i].ID == reqID {
			req = &incoming.Items[i]
		}
	}
	if req == nil {
		t.Fatalf("request %s is not among the incoming requests", reqID)
	}
	id, err := parseID(req.MachineID)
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
	expires := policy.NewTimestamp(time.Now().Add(4 * time.Hour))
	requesterKeyID := os.Getenv("E2E_REQUESTER_KEY_ID")
	if requesterKeyID == "" {
		t.Fatal("E2E_REQUESTER_KEY_ID is required: the key ID of the requester's device key (KeyIDFor of its public key)")
	}
	doc.Grants = append(doc.Grants, policy.Grant{
		ID:          uuid.NewString(),
		Grantee:     policy.Grantee{Type: "user", ID: req.RequesterUserID, ChainRootKeyID: root},
		Permissions: req.Permissions,
		SSHAccounts: req.SSHAccounts,
		DeviceKey:   requesterKeyID,
		ExpiresAt:   &expires,
	})
	doc.Version = head.Version
	doc.PrevHash = head.PrevHash
	doc.IssuedAt = policy.NewTimestamp(time.Now())
	signer, chains, err := chainProof(ctx, api, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("approving %s as signer %s", reqID, signer.UserID)
	env, err := key.Sign(doc)
	if err != nil {
		t.Fatal(err)
	}
	env.Chains = chains
	canon, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]json.RawMessage{"policy": canon})
	if err != nil {
		t.Fatal(err)
	}
	reqUUID, err := parseID(reqID)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := api.ApproveAccessRequestWithBodyWithResponse(ctx, reqUUID, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode() != http.StatusOK {
		t.Fatalf("approve %s: %s", reqID, apiError(resp.StatusCode(), resp.Body))
	}
	t.Logf("approved %s: grant added at policy version %d", reqID, doc.Version)
}

// TestE2EDeviceKeyID prints the key ID of the signed-in CLI device key (policy.KeyIDFor of its public key),
// the value an approver binds a request grant to. DEV ONLY: it runs only when E2E_DEVICE_KEYID is set.
func TestE2EDeviceKeyID(t *testing.T) {
	if os.Getenv("E2E_DEVICE_KEYID") == "" {
		t.Skip("DEV ONLY: set E2E_DEVICE_KEYID to print the device key ID")
	}
	key, err := devicekey.Load(os.Getenv("HSULAB_PORTAL"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("E2E_DEVICE_KEYID_VALUE=%s\n", key.KeyID())
}
