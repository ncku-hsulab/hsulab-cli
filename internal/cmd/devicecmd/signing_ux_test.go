package devicecmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/wordlist"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
)

// testCOSE is a P-256 COSE_Key (ES256) for a passkey request; the CLI only compares and signs its bytes.
func testCOSE(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	// {1: 2, 3: -7, -1: 1, -2: x, -3: y} in canonical CBOR.
	out := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	out = append(out, pub[1:33]...)
	out = append(out, 0x22, 0x58, 0x20)
	return append(out, pub[33:65]...)
}

func passkeyRequest(cose []byte, payload []byte) map[string]any {
	return map[string]any{
		"code": "ABCDE-FGHJK", "kind": "PASSKEY", "status": "PENDING", "label": "iCloud 鑰匙圈",
		"words": wordlist.Fingerprint(cose), "publicKey": policy.EncodeBase64URL(cose), "expiresAt": time.Now(),
		"draft": map[string]any{
			"userId": testUser, "chainSeq": 1, "prevHash": "x", "emptyChain": false,
			"payload": policy.EncodeBase64URL(payload), "challenge": policy.HashBase64URL(payload),
		},
	}
}

// TestApproveSignsAPasskeyLink: a chain started by the CLI gains a passkey; the CLI signs the passkey's link.
func TestApproveSignsAPasskeyLink(t *testing.T) {
	cose := testCOSE(t)
	c := &fakeConnect{}
	env := setup(t, c)
	mgr, _ := env.Factory.Auth()
	approver, err := devicekey.Load(mgr.Portal)
	if err != nil {
		t.Fatal(err)
	}
	c.chainKeys = []string{policy.EncodeBase64URL(approver.Ed25519Public())}
	payload, err := jcs.Marshal(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: testUser, ChainSeq: 1, PrevHash: "x",
		NewKey: policy.SignerRef{KeyID: policy.KeyIDFor(cose), Type: policy.KeyTypeWebAuthn, PublicKey: policy.EncodeBase64URL(cose), Label: "iCloud 鑰匙圈"},
		Label:  "iCloud 鑰匙圈",
	})
	if err != nil {
		t.Fatal(err)
	}
	c.statuses = []map[string]any{passkeyRequest(cose, payload)}
	if err := env.Run(NewCmd, "approve", "ABCDE-FGHJK", "--yes"); err != nil {
		t.Fatalf("approve: %v\n%s", err, env.ErrOut)
	}
	if len(c.posts) != 1 {
		t.Fatalf("%d POSTs", len(c.posts))
	}
	if link, _ := c.posts[0]["link"].(map[string]any); link["payload"] != policy.EncodeBase64URL(payload) {
		t.Fatal("signed payload differs from the draft")
	}
	if !strings.Contains(env.ErrOut.String(), "Passkey") {
		t.Fatalf("summary does not say it is a passkey:\n%s", env.ErrOut)
	}
}

// TestApproveRefusesAKindMismatch: a passkey request whose draft adds a computer key (or keeps a Noise key) is
// never signed.
func TestApproveRefusesAKindMismatch(t *testing.T) {
	cose := testCOSE(t)
	c := &fakeConnect{}
	env := setup(t, c)
	mgr, _ := env.Factory.Auth()
	approver, _ := devicekey.Load(mgr.Portal)
	c.chainKeys = []string{policy.EncodeBase64URL(approver.Ed25519Public())}
	payload, _ := jcs.Marshal(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: testUser, ChainSeq: 1, PrevHash: "x",
		NewKey:   policy.SignerRef{KeyID: policy.KeyIDFor(cose), Type: policy.KeyTypeWebAuthn, PublicKey: policy.EncodeBase64URL(cose), Label: "iCloud 鑰匙圈"},
		NoiseKey: policy.EncodeBase64URL(make([]byte, 32)), Label: "iCloud 鑰匙圈",
	})
	c.statuses = []map[string]any{passkeyRequest(cose, payload)}
	if err := env.Run(NewCmd, "approve", "ABCDE-FGHJK", "--yes"); err == nil {
		t.Fatal("approve signed a passkey draft that carries a Noise key")
	}
	if len(c.posts) != 0 {
		t.Fatalf("%d POSTs, want none", len(c.posts))
	}
}

// fakeReset answers the reset's two calls.
type fakeReset struct {
	refuse string
	posted map[string]any
}

func (f *fakeReset) do(_ context.Context, method, path string, body, out any) error {
	switch {
	case method == http.MethodGet && path == "/device-keys":
		raw, _ := json.Marshal(map[string]any{"userId": testUser})
		return json.Unmarshal(raw, out)
	case method == http.MethodPost && path == "/device-keys/reset":
		if f.refuse != "" {
			return &clierr.Error{Exit: clierr.ExitError, Code: f.refuse, Message: f.refuse}
		}
		raw, _ := json.Marshal(body)
		return json.Unmarshal(raw, &f.posted)
	}
	return errors.New("unexpected call " + method + " " + path)
}

func TestResetStoresTheNewRootKey(t *testing.T) {
	old, _ := devicekey.New()
	var stored []*devicekey.Key
	keys := resetSigner{
		load:    func() (*devicekey.Key, error) { return old, nil },
		fresh:   devicekey.New,
		replace: func(k *devicekey.Key) error { stored = append(stored, k); return nil },
	}
	c := &fakeReset{}
	if err := resetWith(t.Context(), c, keys, "desktop"); err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0] == old {
		t.Fatalf("stored %d keys; the new key must replace the old one", len(stored))
	}
	raw, _ := json.Marshal(c.posted["root"])
	var env policy.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	pinned, _ := stored[0].Pinned()
	chain, err := policy.VerifyChain(testUser, []policy.Envelope{env}, policy.Verifier{})
	if err != nil || len(chain.Keys) != 1 || chain.Keys[0].ID != pinned.ID {
		t.Fatalf("root is not a self-signed link of the new key: %v", err)
	}
}

func TestResetRefusedKeepsTheOldKey(t *testing.T) {
	old, _ := devicekey.New()
	var stored []*devicekey.Key
	keys := resetSigner{
		load:    func() (*devicekey.Key, error) { return old, nil },
		fresh:   devicekey.New,
		replace: func(k *devicekey.Key) error { stored = append(stored, k); return nil },
	}
	err := resetWith(t.Context(), &fakeReset{refuse: "recent_verification_required"}, keys, "desktop")
	if !isRefusal(err, "recent_verification_required") {
		t.Fatalf("err %v, want the refusal", err)
	}
	if len(stored) != 2 || stored[1] != old {
		t.Fatal("a refused reset must put the old key back")
	}
}

// TestHandOffOpensNoSecondTab: right after a browser sign-in that sent this computer's key, the page that approved it
// continues to the signing page, so the link prints the URL and opens nothing.
func TestHandOffOpensNoSecondTab(t *testing.T) {
	c := &fakeConnect{statuses: []map[string]any{
		{"code": "ABCDE-FGHJK", "status": "LINKED", "label": "laptop", "words": []string{}, "publicKey": "", "expiresAt": time.Now()},
	}}
	env := setup(t, c)
	var opened []string
	env.Factory.Browser = func(url string) error { opened = append(opened, url); return nil }
	if err := runLink(t.Context(), env.Factory, "laptop", false, true); err != nil {
		t.Fatalf("link: %v\n%s", err, env.ErrOut)
	}
	if len(opened) != 0 {
		t.Fatalf("opened %v, want no tab", opened)
	}
	if !strings.Contains(env.ErrOut.String(), "/security/devices/link/ABCDE-FGHJK") {
		t.Fatalf("link not printed:\n%s", env.ErrOut)
	}
}
