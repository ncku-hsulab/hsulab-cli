package machinecmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
)

// deviceChain is GET /device-keys: the chain once (Links, root first, each entry without a proof) and per key the
// length of the prefix that proves it as a signer (PROTOCOL.md 12.27).
type deviceChain struct {
	UserID         string            `json:"userId"`
	ChainRootKeyID string            `json:"chainRootKeyId"`
	Links          []json.RawMessage `json:"links"`
	Items          []chainItem       `json:"items"`
}

// chainItem is one key of GET /device-keys.
type chainItem struct {
	PublicKey   string  `json:"publicKey"`
	Kind        string  `json:"kind"`
	RevokedAt   *string `json:"revokedAt"`
	ProofLength int     `json:"proofLength"`
}

// readDeviceChain reads the caller's device chain from Connect.
func readDeviceChain(ctx context.Context, api *connectapi.ClientWithResponses) (deviceChain, error) {
	resp, err := api.ListDeviceKeysWithResponse(ctx)
	if err != nil {
		return deviceChain{}, err
	}
	if resp.StatusCode() != http.StatusOK {
		return deviceChain{}, apiError(resp.StatusCode(), resp.Body)
	}
	var chain deviceChain
	if err := json.Unmarshal(resp.Body, &chain); err != nil {
		return deviceChain{}, fmt.Errorf("read the device chain: %w", err)
	}
	return chain, nil
}

// chainProof returns the signer chain of the signed-in person and the proof a document they sign carries
// (PROTOCOL.md 4.1, 12.27).
func chainProof(ctx context.Context, api *connectapi.ClientWithResponses) (policy.SignerChain, []policy.ChainProof, error) {
	chain, err := readDeviceChain(ctx, api)
	if err != nil {
		return policy.SignerChain{}, nil, err
	}
	links, err := signerLinks(chain)
	if err != nil {
		return policy.SignerChain{}, nil, err
	}
	return policy.SignerChain{UserID: chain.UserID, RootKeyID: chain.ChainRootKeyID}, []policy.ChainProof{{Links: links}}, nil
}

// signerLinks is the shortest prefix of the chain that proves every active device key of the person (the longest
// proofLength among them), so the proof holds whichever key signs. MACHINE entries enrolled later are not in it, so
// the proof does not grow with the person's machines.
func signerLinks(chain deviceChain) ([]policy.Envelope, error) {
	n := 0
	for _, item := range chain.Items {
		if item.RevokedAt == nil && item.Kind != "MACHINE" && item.ProofLength > n {
			n = item.ProofLength
		}
	}
	if n > policy.MaxChainLinks {
		return nil, errors.New(msg.T("chain_too_long", n, policy.MaxChainLinks))
	}
	if n > len(chain.Links) {
		return nil, fmt.Errorf("the device chain has %d links, a key needs %d", len(chain.Links), n)
	}
	return decodeLinks(chain.Links[:n])
}

// decodeLinks decodes chain entries.
func decodeLinks(raws []json.RawMessage) ([]policy.Envelope, error) {
	links := make([]policy.Envelope, 0, len(raws))
	for _, raw := range raws {
		env, err := policy.DecodeEnvelope(raw)
		if err != nil {
			return nil, fmt.Errorf("read a chain link: %w", err)
		}
		links = append(links, env)
	}
	return links, nil
}

// SignerProof is chainProof for other commands (hsulab approve): the signed-in device key's chain and its proof.
func SignerProof(ctx context.Context, api *connectapi.ClientWithResponses) (policy.SignerChain, []policy.ChainProof, error) {
	return chainProof(ctx, api)
}
