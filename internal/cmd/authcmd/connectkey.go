package authcmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// connectKeyMax is Portal's limit for the connect_key parameter, in characters (CONNECT-BRIDGE D6).
const connectKeyMax = 512

// deviceLabelMax is the longest label a device link may carry (Portal: 1 to 80 printable characters).
const deviceLabelMax = 80

// signedDeviceMessage is printed when Connect stored this computer's key under the passkey root.
const signedDeviceMessage = "已用你的 passkey 建立簽名裝置，並加入這台電腦。"

// connectKeyFor encodes the connect_key parameter for a new CLI key: base64url, unpadded, of the canonical JSON
// {"label","noiseKey","publicKey"}. publicKey is the raw Ed25519 key and noiseKey the X25519 key, 32 bytes each.
func connectKeyFor(publicKey, noiseKey []byte, label string) (string, error) {
	if len(publicKey) != 32 || len(noiseKey) != 32 {
		return "", errors.New("connect_key needs 32-byte public and noise keys")
	}
	if !validDeviceLabel(label) {
		return "", fmt.Errorf("the device label must be 1 to %d printable characters", deviceLabelMax)
	}
	canonical, err := jcs.Marshal(map[string]string{
		"label":     label,
		"noiseKey":  policy.EncodeBase64URL(noiseKey),
		"publicKey": policy.EncodeBase64URL(publicKey),
	})
	if err != nil {
		return "", err
	}
	param := policy.EncodeBase64URL(canonical)
	if len(param) > connectKeyMax {
		return "", fmt.Errorf("connect_key is %d characters, over the %d limit", len(param), connectKeyMax)
	}
	return param, nil
}

// connectKeyParam is connectKeyFor for this computer's key.
func connectKeyParam(key *devicekey.Key, label string) (string, error) {
	return connectKeyFor(key.Ed25519Public(), key.X25519Public(), label)
}

// validDeviceLabel reports whether label has 1 to 80 characters, none of them a control or format character.
func validDeviceLabel(label string) bool {
	n := 0
	for _, r := range label {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.In(r, unicode.Zl, unicode.Zp) {
			return false
		}
		n++
	}
	return n >= 1 && n <= deviceLabelMax
}

// verifyPasskeyRootGrant checks that the link Portal returned is the link for this computer: link 1 of a new
// chain (chainSeq 1, prevHash ""), with this computer's public and noise keys and label, in canonical form.
// It returns the parsed signature for the POST.
func verifyPasskeyRootGrant(grant *auth.DeviceLinkGrant, key *devicekey.Key, label string) (connectapi.Envelope_Signatures_Item, error) {
	var sig connectapi.Envelope_Signatures_Item
	if grant.PasskeyRoot == nil || grant.PasskeyRoot.CredentialID == "" || grant.PasskeyRoot.PublicKey == "" {
		return sig, errors.New("the sign-in returned no passkey root")
	}
	raw, err := policy.DecodeBase64URL(grant.Payload)
	if err != nil {
		return sig, fmt.Errorf("read the device link: %w", err)
	}
	if canonical, err := jcs.Canonicalize(raw); err != nil || !bytes.Equal(canonical, raw) {
		return sig, errors.New("the device link is not canonical")
	}
	var link policy.DeviceLink
	if err := json.Unmarshal(raw, &link); err != nil {
		return sig, fmt.Errorf("read the device link: %w", err)
	}
	pinned, err := key.Pinned()
	if err != nil {
		return sig, err
	}
	switch {
	case link.Type != policy.TypeDeviceLink:
		return sig, errors.New("the link is not a device link")
	case link.ChainSeq != 1 || link.PrevHash != "":
		return sig, errors.New("the link is not link 1 of a new chain")
	case link.NewKey.PublicKey != pinned.Ref(label).PublicKey:
		return sig, errors.New("the link names another public key")
	case link.NoiseKey != policy.EncodeBase64URL(key.X25519Public()):
		return sig, errors.New("the link names another noise key")
	case link.Label != label:
		return sig, errors.New("the link names another label")
	}
	if err := json.Unmarshal(grant.Signature, &sig); err != nil {
		return sig, fmt.Errorf("the sign-in returned an unreadable passkey signature: %w", err)
	}
	return sig, nil
}

// publishPasskeyRootGrant stores the passkey-signed link 1 with Connect (POST /device-keys with the passkey root).
// Any refusal is returned to the caller, which falls back to the pending-link flow.
func publishPasskeyRootGrant(ctx context.Context, client *connectapi.ClientWithResponses, grant *auth.DeviceLinkGrant, sig connectapi.Envelope_Signatures_Item) error {
	body, err := json.Marshal(map[string]any{
		"passkeyRoot": map[string]string{"credentialId": grant.PasskeyRoot.CredentialID, "publicKey": grant.PasskeyRoot.PublicKey},
		"link": map[string]any{
			"payload":    grant.Payload,
			"signatures": []connectapi.Envelope_Signatures_Item{sig},
		},
	})
	if err != nil {
		return err
	}
	resp, err := client.CreateDeviceKeyWithBodyWithResponse(ctx, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	if resp.StatusCode() != 201 {
		var problem struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(resp.Body, &problem)
		return &clierr.Error{Exit: clierr.ExitError, Code: problem.Code, Message: problem.Detail, Err: fmt.Errorf("HTTP %d", resp.StatusCode())}
	}
	return nil
}

// fingerprintFor is the fingerprint the browser shows for this computer's key: the first 16 hex characters of
// keyId (sha256 of the raw 32-byte Ed25519 public key), grouped by four. The approve page renders the same string.
func fingerprintFor(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	hexed := hex.EncodeToString(sum[:])[:16]
	return hexed[0:4] + " " + hexed[4:8] + " " + hexed[8:12] + " " + hexed[12:16]
}

// d6FallbackLine says, in one line, why the sign-in did not add this computer and what happens next. The raw
// Connect code is kept for debug output only (HSULAB_DEBUG).
func d6FallbackLine(err error) string {
	return "登入時的簽署沒有成功（" + shortReason(err) + "），改用連結頁再確認一次。"
}

// shortReason maps a refusal to a few words for a person.
func shortReason(err error) string {
	var ce *clierr.Error
	if errors.As(err, &ce) {
		switch {
		case ce.Code == "chain_exists":
			return "已有簽名裝置"
		case strings.Contains(strings.ToLower(ce.Message), "origin"):
			return "來源不符"
		case strings.Contains(ce.Code, "passkey"), strings.Contains(ce.Code, "webauthn"):
			return "passkey 驗證沒有通過"
		case strings.Contains(ce.Code, "mismatch"):
			return "金鑰不符"
		}
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "another public key"), strings.Contains(msg, "another noise key"):
		return "金鑰不符"
	case strings.Contains(msg, "link 1"), strings.Contains(msg, "passkey root"):
		return "連結格式不符"
	}
	return "未知原因"
}

// finishPasskeyRoot verifies the sign-in's link and stores it. It reports success on streams; any problem is
// returned silently to the caller, which continues with the pending-link flow.
func finishPasskeyRoot(ctx context.Context, streams *iostreams.IOStreams, client *connectapi.ClientWithResponses, grant *auth.DeviceLinkGrant, key *devicekey.Key, label string) error {
	sig, err := verifyPasskeyRootGrant(grant, key, label)
	if err != nil {
		return err
	}
	if err := publishPasskeyRootGrant(ctx, client, grant, sig); err != nil {
		return err
	}
	cmdutil.Status(streams, signedDeviceMessage)
	return nil
}
