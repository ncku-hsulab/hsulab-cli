package authcmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/devicekey"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"
)

// Chain root on first sign-in (PROTOCOL.md 12.1, user decision 2026-11-30). When the account has no
// device chain yet and no passkey, this computer's key becomes the chain root: it signs its own
// first link and Connect records it under the sign-in's fresh auth_time (5 minutes). Any sign-in mode
// may do this, device-code included. An account with a passkey is refused by Connect, and this
// computer is not added.

// rootOutcome says what happened to the chain on this sign-in.
type rootOutcome int

const (
	rootAlreadyInChain rootOutcome = iota // the chain exists: nothing to do here
	rootCreated                           // this computer started the chain
)

// rootRefused is a refusal Connect gave with a stable code.
type rootRefused struct {
	Code   string
	Status int
}

func (e *rootRefused) Error() string {
	return fmt.Sprintf("Connect refused the chain root (%s)", e.Code)
}

// registerChainRoot starts the chain with this computer's key when the account has none.
func registerChainRoot(ctx context.Context, f *cmdutil.Factory, portal, label string) (rootOutcome, error) {
	key, err := devicekey.Load(portal)
	if err != nil {
		return 0, fmt.Errorf("prepare this computer's key: %w", err)
	}
	client, err := connectapi.NewAuthorizedClient(f.HTTP(), connectapi.NewTokens(f.Portal))
	if err != nil {
		return 0, err
	}
	list, err := client.ListDeviceKeysWithResponse(ctx)
	if err != nil {
		return 0, err
	}
	if list.JSON200 == nil {
		return 0, fmt.Errorf("connect did not list the device chain (HTTP %d)", list.StatusCode())
	}
	if len(list.JSON200.Items) > 0 {
		return rootAlreadyInChain, nil
	}
	pinned, err := key.Pinned()
	if err != nil {
		return 0, err
	}
	link := policy.DeviceLink{
		Type:     policy.TypeDeviceLink,
		UserID:   list.JSON200.UserId.String(),
		ChainSeq: 0,
		NewKey:   pinned.Ref(label),
		NoiseKey: policy.EncodeBase64URL(key.X25519Public()),
		Label:    label,
	}
	env, err := key.Sign(link)
	if err != nil {
		return 0, err
	}
	// Envelope has the same JSON shape in the policy package and in the generated client.
	raw, err := json.Marshal(env)
	if err != nil {
		return 0, err
	}
	var envelope connectapi.Envelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return 0, err
	}
	pub := policy.EncodeBase64URL(key.Ed25519Public())
	body, err := connectapi.DeviceKeyBody(connectapi.CreateDeviceKeyRequest{
		Kind: connectapi.CreateDeviceKeyRequestKindCLI, Label: label, Link: envelope, PublicKey: &pub,
	})
	if err != nil {
		return 0, err
	}
	resp, err := client.CreateDeviceKeyWithResponse(ctx, body)
	if err != nil {
		return 0, err
	}
	if resp.JSON201 != nil {
		return rootCreated, nil
	}
	var problem struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(resp.Body, &problem)
	return 0, &rootRefused{Code: problem.Code, Status: resp.StatusCode()}
}

// explainRootOutcome tells the person what the sign-in did to the device chain.
func explainRootOutcome(streams *iostreams.IOStreams, outcome rootOutcome, err error) {
	var refused *rootRefused
	switch {
	case err == nil && outcome == rootCreated:
		cmdutil.Status(streams, "Started your device chain with this computer. Connect has been told.")
	case err == nil:
		// The chain already has keys; approve this computer from a signed device if it is not in it yet.
	case errors.As(err, &refused) && refused.Code == "passkey_root_required":
		cmdutil.Status(streams, "This account has a passkey, so its device chain must start from the passkey. "+
			"This computer was not added. Run `hsulab device link`, which opens the signing page for this computer, "+
			"or approve this device from another signed device with `hsulab device approve <code>`.")
	case errors.As(err, &refused) && refused.Code == "recent_verification_required":
		cmdutil.Status(streams, "This computer was not added: the sign-in was not recent enough to start your device chain. Run `hsulab auth login` again.")
	default:
		cmdutil.Status(streams, "warning: could not start your device chain: %v", err)
	}
}
