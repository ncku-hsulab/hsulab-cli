package machinecmd

// DEV ONLY. The local e2e harness (hsulab-connect deploy/local) reads the requester's device key ID, to check
// that the request names the device the harness signed in on. Approval itself is `hsulab connect machine requests approve`
// (requests.go), which the harness runs as the owner. Production approval goes through the dashboard.

import (
	"fmt"
	"os"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
)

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
