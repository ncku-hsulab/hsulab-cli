package authcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/auth"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
)

// Device links (CONNECT-BRIDGE D6). A browser sign-in can add this computer's key to the person's
// device chain: the CLI builds the link request from the chain head it reads from Connect, the
// sign-in page asks a passkey to sign it, and the CLI stores the signed link with Connect. This
// needs an existing sign-in, because the request names the person and the chain head.

// deviceLinkRequest builds the base64url device-link/1 payload for key, linked under the person's
// current chain head. reason explains why no link is offered (the chain is empty, or this key is
// already in it); the sign-in then continues without one.
func deviceLinkRequest(ctx context.Context, f *cmdutil.Factory, key *devicekey.Key, label string) (payload, reason string, err error) {
	client, err := connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal))
	if err != nil {
		return "", "", err
	}
	resp, err := client.ListDeviceKeysWithResponse(ctx)
	if err != nil {
		return "", "", err
	}
	if resp.JSON200 == nil {
		return "", fmt.Sprintf("Connect did not list the device chain (HTTP %d)", resp.StatusCode()), nil
	}
	ed := key.Ed25519Public()
	var head []connectapi.Envelope
	for _, item := range resp.JSON200.Items {
		if item.PublicKey == policy.EncodeBase64URL(ed) {
			return "", "this computer is already in your signed devices", nil
		}
		if item.Links != nil && len(*item.Links) > len(head) {
			head = *item.Links
		}
	}
	if len(head) == 0 {
		// An empty chain starts with a passkey root (PROTOCOL.md 12.1, 2026-11-30). The first link has no
		// previous head: the passkey that signs it is the root, and the browser picks which one that is.
		passkeys, err := listPasskeys(ctx, f)
		if err != nil {
			return "", "", err
		}
		if len(passkeys) == 0 {
			return "", "this account has no passkey, so this computer becomes the chain root when you sign in", nil
		}
		return buildDeviceLink(resp.JSON200.UserId.String(), 1, "", key, label)
	}
	raw, err := policy.DecodeBase64URL(head[len(head)-1].Payload)
	if err != nil {
		return "", "", fmt.Errorf("read the chain head: %w", err)
	}
	// A MACHINE entry is an approval bundle; the head is the hash of the link it embeds (PROTOCOL.md 12.1a).
	headHash, err := policy.ChainEntryHash(raw)
	if err != nil {
		return "", "", fmt.Errorf("read the chain head: %w", err)
	}
	return buildDeviceLink(resp.JSON200.UserId.String(), uint64(len(head)), headHash, key, label)
}

// buildDeviceLink returns the base64url canonical device-link/1 payload that adds key to userID's chain at
// chainSeq, after prevHash.
func buildDeviceLink(userID string, chainSeq uint64, prevHash string, key *devicekey.Key, label string) (string, string, error) {
	pinned, err := key.Pinned()
	if err != nil {
		return "", "", err
	}
	link := policy.DeviceLink{
		Type:     policy.TypeDeviceLink,
		UserID:   userID,
		ChainSeq: chainSeq,
		PrevHash: prevHash,
		NewKey:   pinned.Ref(label),
		NoiseKey: policy.EncodeBase64URL(key.X25519Public()),
		Label:    label,
	}
	canonical, err := jcs.Marshal(link)
	if err != nil {
		return "", "", err
	}
	return policy.EncodeBase64URL(canonical), "", nil
}

// publishDeviceLink stores the passkey-signed link with Connect and keeps a copy on this computer.
// Connect keeps the link; the Portal keeps nothing after the sign-in. An empty chain is started by the
// passkey root (publishPasskeyRoot); a chain that exists takes the link as a normal chain entry.
func publishDeviceLink(ctx context.Context, f *cmdutil.Factory, grant *auth.DeviceLinkGrant, label string) error {
	var sig connectapi.Envelope_Signatures_Item
	if err := json.Unmarshal(grant.Signature, &sig); err != nil {
		return fmt.Errorf("the sign-in returned an unreadable passkey signature: %w", err)
	}
	saved, err := json.Marshal(map[string]any{"payload": grant.Payload, "signatures": []json.RawMessage{grant.Signature}})
	if err != nil {
		return err
	}
	if err := devicekey.SaveLink(saved); err != nil {
		return fmt.Errorf("keep a copy of the device link: %w", err)
	}
	client, err := connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal))
	if err != nil {
		return err
	}
	// The chain is read again: the sign-in may have changed it since the link was requested.
	list, err := client.ListDeviceKeysWithResponse(ctx)
	if err != nil {
		return err
	}
	if list.JSON200 == nil {
		return fmt.Errorf("connect did not list the device chain (HTTP %d)", list.StatusCode())
	}
	if len(list.JSON200.Items) == 0 {
		return publishPasskeyRoot(ctx, f, grant)
	}
	// Connect requires publicKey: the CLI key that the passkey link adds (the link's newKey).
	newKey, err := linkNewKeyPublic(grant.Payload)
	if err != nil {
		return err
	}
	body, err := connectapi.DeviceKeyBody(connectapi.CreateDeviceKeyRequest{
		Kind:      connectapi.CreateDeviceKeyRequestKindCLI,
		Label:     label,
		PublicKey: &newKey,
		Link: connectapi.Envelope{
			Payload:    grant.Payload,
			Signatures: []connectapi.Envelope_Signatures_Item{sig},
		},
	})
	if err != nil {
		return err
	}
	resp, err := client.CreateDeviceKeyWithResponse(ctx, body)
	if err != nil {
		return err
	}
	if resp.JSON201 == nil {
		return deviceLinkRefused(resp.StatusCode(), resp.Body)
	}
	return nil
}

// passkeyItem is one passkey of the signed-in person, from GET /api/v1/me/passkeys.
type passkeyItem struct {
	CredentialID string `json:"credentialId"`
	PublicKey    string `json:"publicKey"`
}

// listPasskeys returns the signed-in person's own passkeys from the Portal.
func listPasskeys(ctx context.Context, f *cmdutil.Factory) ([]passkeyItem, error) {
	portal, err := f.Portal()
	if err != nil {
		return nil, err
	}
	var out []passkeyItem
	if err := portal.Do(ctx, api.Request{Method: http.MethodGet, Path: "/api/v1/me/passkeys"}, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// publishPasskeyRoot starts the chain with the passkey that signed the link (PROTOCOL.md 12.1, "Passkey-rooted
// chain creation"). The passkey is the one whose key ID is the link signature's keyId. Connect checks the
// assertion against that key, so the CLI only has to pick the matching listed credential.
func publishPasskeyRoot(ctx context.Context, f *cmdutil.Factory, grant *auth.DeviceLinkGrant) error {
	var sig struct {
		KeyID string `json:"keyId"`
	}
	if err := json.Unmarshal(grant.Signature, &sig); err != nil {
		return fmt.Errorf("the sign-in returned an unreadable passkey signature: %w", err)
	}
	passkeys, err := listPasskeys(ctx, f)
	if err != nil {
		return fmt.Errorf("read your passkeys: %w", err)
	}
	var root *passkeyItem
	for i := range passkeys {
		cose, err := policy.DecodeBase64URL(passkeys[i].PublicKey)
		if err != nil {
			continue
		}
		if policy.KeyIDFor(cose) == sig.KeyID {
			root = &passkeys[i]
			break
		}
	}
	if root == nil {
		return &clierr.Error{
			Exit: clierr.ExitError, Code: "passkey_not_listed",
			Message: "the passkey that signed this computer's link is not one of your passkeys",
			Hint:    "sign in again with `hsulab auth login`",
		}
	}
	body, err := json.Marshal(map[string]any{
		"passkeyRoot": map[string]string{"credentialId": root.CredentialID, "publicKey": root.PublicKey},
		"link": map[string]any{
			"payload":    grant.Payload,
			"signatures": []json.RawMessage{grant.Signature},
		},
	})
	if err != nil {
		return err
	}
	client, err := connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal))
	if err != nil {
		return err
	}
	resp, err := client.CreateDeviceKeyWithBodyWithResponse(ctx, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	if resp.StatusCode() != http.StatusCreated {
		return deviceLinkRefused(resp.StatusCode(), resp.Body)
	}
	return nil
}

// deviceLinkRefused is the error for a link that Connect did not store. The copy stays on this computer.
func deviceLinkRefused(status int, body []byte) error {
	return &clierr.Error{
		Exit: clierr.ExitError, Code: "device_link_refused",
		Message: fmt.Sprintf("Connect did not add this computer to your devices (HTTP %d)", status),
		Hint:    "the copy is kept locally; sign in again to retry",
		Err:     errors.New(string(body)),
	}
}

// linkNewKeyPublic returns the publicKey (base64url) of the key that a base64url device link adds.
func linkNewKeyPublic(payload string) (string, error) {
	raw, err := policy.DecodeBase64URL(payload)
	if err != nil {
		return "", fmt.Errorf("read the device link: %w", err)
	}
	var link policy.DeviceLink
	if err := json.Unmarshal(raw, &link); err != nil {
		return "", fmt.Errorf("read the device link: %w", err)
	}
	if link.NewKey.PublicKey == "" {
		return "", errors.New("the device link names no public key")
	}
	return link.NewKey.PublicKey, nil
}
