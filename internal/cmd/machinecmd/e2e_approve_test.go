package machinecmd

// DEV ONLY. The local e2e harness (hsulab-connect deploy/local) approves a method A enrollment with
// the CLI device key, because the e2e stack has no passkey. It runs only when E2E_APPROVE_CODE is set,
// so `go test` never reaches Connect. Production approval goes through the Portal dashboard.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

func e2eFactory() *cmdutil.Factory {
	httpClient := &http.Client{Timeout: 60 * time.Second}
	loadConfig := sync.OnceValues(config.Load)
	f := &cmdutil.Factory{
		IOStreams: iostreams.System(),
		Config:    loadConfig,
		HTTP:      func() *http.Client { return httpClient },
		Now:       time.Now,
	}
	f.Auth = sync.OnceValues(func() (*auth.Manager, error) {
		cfg, err := loadConfig()
		if err != nil {
			return nil, err
		}
		portal, err := config.NormalizeOrigin(cfg.PortalURL())
		if err != nil {
			return nil, err
		}
		store, err := auth.NewStore()
		if err != nil {
			return nil, err
		}
		return auth.NewManager(portal, store, httpClient)
	})
	return f
}

// TestE2EApproveMethodA approves the method A enrollment E2E_APPROVE_CODE for the machine whose
// identity JSON (`hsulab daemon identity`) is in E2E_MACHINE_IDENTITY. The genesis is signed by the
// signed-in CLI device key, as method B does.
func TestE2EApproveMethodA(t *testing.T) {
	code := os.Getenv("E2E_APPROVE_CODE")
	if code == "" {
		t.Skip("E2E_APPROVE_CODE is not set")
	}
	var id localapi.Identity
	if err := json.Unmarshal([]byte(os.Getenv("E2E_MACHINE_IDENTITY")), &id); err != nil {
		t.Fatalf("E2E_MACHINE_IDENTITY: %v", err)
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
	preview, err := api.PreviewEnrollmentWithResponse(ctx, code, nil)
	if err != nil {
		t.Fatal(err)
	}
	if preview.JSON200 == nil {
		t.Fatalf("preview: %s", apiError(preview.StatusCode(), preview.Body))
	}
	inputs, err := genesisInputsFor(ctx, api, key, id)
	if err != nil {
		t.Fatal(err)
	}
	machineID := preview.JSON200.MachineId.String()
	genesis, machineLink, err := signGenesis(key, inputs, machineID, preview.JSON200.Name, string(preview.JSON200.Kind), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"userCode":      code,
		"genesisPolicy": json.RawMessage(genesis),
		"machineLink":   json.RawMessage(machineLink),
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseID(machineID)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := api.ApproveEnrollmentWithBodyWithResponse(ctx, parsed, "application/json", bytesReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode() != http.StatusCreated {
		t.Fatalf("approve: %s", apiError(resp.StatusCode(), resp.Body))
	}
	t.Logf("approved enrollment %s", machineID)
}
