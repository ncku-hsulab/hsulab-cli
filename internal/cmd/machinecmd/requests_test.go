package machinecmd

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ncku-hsulab/hsulab-connect/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
)

func TestBuildRequestGrantMatchesRequest(t *testing.T) {
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	keyID := "sha256:" + strings.Repeat("ab", 32)
	root := "sha256:" + strings.Repeat("cd", 32)
	dur := 3600
	req := connectapi.AccessRequest{
		Id:                      uuid.New(),
		MachineId:               uuid.New(),
		RequesterUserId:         uuid.New(),
		Permissions:             []connectapi.AccessRequestPermissions{"VIEW", "SSH"},
		SshAccounts:             []string{"root"},
		DurationSec:             &dur,
		RequesterChainRootKeyId: &root,
	}
	if err := json.Unmarshal([]byte(`{"keyId":"`+keyID+`"}`), &req.RequesterDevice); err != nil {
		t.Fatal(err)
	}
	grant := buildRequestGrant(req, now)
	if grant.Grantee.Type != "user" || grant.Grantee.ID != req.RequesterUserId.String() || grant.Grantee.ChainRootKeyID != root {
		t.Fatalf("grantee = %+v", grant.Grantee)
	}
	if grant.DeviceKey != keyID || len(grant.Permissions) != 2 || grant.SSHAccounts[0] != "root" {
		t.Fatalf("grant = %+v", grant)
	}
	if grant.ExpiresAt == nil || !grant.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("expiry = %v, want one hour from now", grant.ExpiresAt)
	}
	req.DurationSec = nil
	permanent := buildRequestGrant(req, now)
	if permanent.ExpiresAt != nil {
		t.Fatalf("permanent request got an expiry: %v", permanent.ExpiresAt)
	}
}

func TestUntilText(t *testing.T) {
	if got := untilText(nil, time.Now()); got != "永久" {
		t.Fatalf("permanent = %q", got)
	}
	d := 60
	if got := untilText(&d, time.Now()); got == "" || got == "永久" {
		t.Fatalf("timed = %q", got)
	}
}

func TestGrantWordsAreSixAndStable(t *testing.T) {
	grant := policyGrantForTest()
	a, err := grantWords(grant)
	if err != nil {
		t.Fatal(err)
	}
	b, err := grantWords(grant)
	if err != nil {
		t.Fatal(err)
	}
	if a != b || len(strings.Fields(a)) != 6 {
		t.Fatalf("words %q / %q", a, b)
	}
}

// policyGrantForTest is a fixed grant for the word check.
func policyGrantForTest() policy.Grant {
	return policy.Grant{ID: "00000000-0000-4000-8000-000000000001", Grantee: policy.Grantee{Type: "user", ID: "00000000-0000-4000-8000-00000000000c"}, Permissions: []string{"VIEW"}}
}
