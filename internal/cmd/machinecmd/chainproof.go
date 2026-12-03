package machinecmd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
)

// chainProof returns the signer chain of the signed-in device key and the links from its root to the key
// (the same chain proof genesisInputsFor reads, PROTOCOL.md 4.1).
func chainProof(ctx context.Context, api *connectapi.ClientWithResponses) (policy.SignerChain, []policy.ChainProof, error) {
	resp, err := api.ListDeviceKeysWithResponse(ctx)
	if err != nil {
		return policy.SignerChain{}, nil, err
	}
	if resp.StatusCode() != http.StatusOK {
		return policy.SignerChain{}, nil, apiError(resp.StatusCode(), resp.Body)
	}
	var chain struct {
		UserID         string      `json:"userId"`
		ChainRootKeyID string      `json:"chainRootKeyId"`
		Items          []chainItem `json:"items"`
	}
	if err := json.Unmarshal(resp.Body, &chain); err != nil {
		return policy.SignerChain{}, nil, err
	}
	links, err := fullChainLinks(chain.Items)
	if err != nil {
		return policy.SignerChain{}, nil, err
	}
	return policy.SignerChain{UserID: chain.UserID, RootKeyID: chain.ChainRootKeyID}, []policy.ChainProof{{Links: links}}, nil
}

// fullChainLinks returns the whole chain, root to head. The chain is linear, so the entry with the most links
// carries every link of it, including the links a revoked key signed further down (protocol v0.2.0 refuses a
// proof that stops short of a revocation position). A chain longer than policy.MaxChainLinks cannot be proven.
func fullChainLinks(items []chainItem) ([]policy.Envelope, error) {
	var longest []json.RawMessage
	for _, item := range items {
		if len(item.Links) > len(longest) {
			longest = item.Links
		}
	}
	if len(longest) > policy.MaxChainLinks {
		return nil, errors.New(msg.T("chain_too_long", len(longest), policy.MaxChainLinks))
	}
	links := make([]policy.Envelope, 0, len(longest))
	for _, raw := range longest {
		env, err := policy.DecodeEnvelope(raw)
		if err != nil {
			return nil, err
		}
		links = append(links, env)
	}
	return links, nil
}

// chainItem is one entry of GET /device-keys; Links are the root-to-key proof of that entry.
type chainItem struct {
	PublicKey string            `json:"publicKey"`
	Links     []json.RawMessage `json:"links"`
}

// SignerProof is chainProof for other commands (hsulab approve): the signed-in device key's chain and its proof.
func SignerProof(ctx context.Context, api *connectapi.ClientWithResponses) (policy.SignerChain, []policy.ChainProof, error) {
	return chainProof(ctx, api)
}
