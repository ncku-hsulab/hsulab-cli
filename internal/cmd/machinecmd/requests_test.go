package machinecmd

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// requesterFixture returns a request whose device is a real Ed25519 key, with the fields the server sends.
func requesterFixture(t *testing.T) (requestItem, ed25519.PublicKey) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyID := policy.KeyIDFor(pub)
	root := "sha256:" + strings.Repeat("cd", 32)
	dur := 3600
	req := connectapi.AccessRequest{
		Id:                      uuid.New(),
		MachineId:               uuid.New(),
		RequesterUserId:         uuid.New(),
		Permissions:             []connectapi.AccessRequestPermissions{"SSH"},
		SshAccounts:             []string{"root"},
		DurationSec:             &dur,
		RequesterChainRootKeyId: &root,
		Status:                  connectapi.AccessRequestStatusPENDING,
	}
	body := `{"keyId":"` + keyID + `","publicKey":"` + policy.EncodeBase64URL(pub) + `","words":"` + strings.Join(wordlist.Fingerprint(pub), " ") + `"}`
	if err := json.Unmarshal([]byte(body), &req.RequesterDevice); err != nil {
		t.Fatal(err)
	}
	return requestItem{AccessRequest: req}, pub
}

func errCode(err error) string {
	var e *clierr.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestRequesterDeviceKeyBindsPublicKey(t *testing.T) {
	item, pub := requesterFixture(t)
	keyID, words, err := requesterDeviceKey(item)
	if err != nil {
		t.Fatal(err)
	}
	if keyID != policy.KeyIDFor(pub) || len(words) != 6 {
		t.Fatalf("keyID %q words %v", keyID, words)
	}
}

func TestRequesterDeviceKeyRefusesMismatch(t *testing.T) {
	item, _ := requesterFixture(t)
	other, _ := requesterFixture(t)
	// The server names one key but sends another public key.
	item.RequesterDevice.PublicKey = other.RequesterDevice.PublicKey
	if _, _, err := requesterDeviceKey(item); errCode(err) != "requester_device_key_mismatch" {
		t.Fatalf("mismatched key: %v", err)
	}
}

func TestRequesterDeviceKeyRefusesWordsMismatch(t *testing.T) {
	item, _ := requesterFixture(t)
	item.RequesterDevice.Words = "a b c d e f"
	if _, _, err := requesterDeviceKey(item); errCode(err) != "requester_device_words_mismatch" {
		t.Fatalf("wrong words: %v", err)
	}
}

func TestRequesterDeviceKeyRefusesWithoutPublicKey(t *testing.T) {
	item, _ := requesterFixture(t)
	item.RequesterDevice.PublicKey = ""
	if _, _, err := requesterDeviceKey(item); errCode(err) != "requester_device_key_unavailable" {
		t.Fatalf("no public key: %v", err)
	}
	item.RequesterDevice = nil
	if _, _, err := requesterDeviceKey(item); errCode(err) != "requester_device_unknown" {
		t.Fatalf("no device: %v", err)
	}
}

func TestDecodeRequestExtrasHostAndGrantEnd(t *testing.T) {
	end := "2026-12-01T10:00:00Z"
	body := []byte(`{"items":[{"id":"` + uuid.NewString() + `","status":"APPROVED",
		"requesterHost":{"hostname":"laptop","os":"darwin","sourceIp":"192.0.2.5"},
		"grantEndsAt":"` + end + `","requesterDevice":{"keyId":"sha256:` + strings.Repeat("ab", 32) + `"}}]}`)
	extras := decodeRequestExtras(body)
	if len(extras) != 1 {
		t.Fatalf("extras = %v", extras)
	}
	for _, ex := range extras {
		if ex.Host == nil || ex.Host.Hostname != "laptop" || ex.Host.SourceIP != "192.0.2.5" {
			t.Fatalf("host = %+v", ex.Host)
		}
	}
	// The approved grant's end comes from the contract's grantEndsAt.
	item := requestItem{AccessRequest: connectapi.AccessRequest{Status: connectapi.AccessRequestStatusAPPROVED}}
	ts, err := time.Parse(time.RFC3339, end)
	if err != nil {
		t.Fatal(err)
	}
	item.GrantEndsAt = &ts
	if got := requestUntil(item, time.Now()); got != ts.Local().Format("2006-01-02 15:04") {
		t.Fatalf("approved until = %q", got)
	}
	item.GrantEndsAt = nil
	if got := requestUntil(item, time.Now()); got != "永久" {
		t.Fatalf("approved permanent grant = %q", got)
	}
	dur := 60
	item.DurationSec = &dur
	if got := requestUntil(item, time.Now()); got != "—" {
		t.Fatalf("approved timed grant without end = %q", got)
	}
	if got := decodeRequestExtras([]byte("not json")); len(got) != 0 {
		t.Fatalf("garbage body yields extras: %v", got)
	}
}

func TestRequestURL(t *testing.T) {
	if got := requestURL("https://portal.example.test/", "r1"); got != "https://portal.example.test/connect/requests/r1" {
		t.Fatalf("url = %q", got)
	}
}
