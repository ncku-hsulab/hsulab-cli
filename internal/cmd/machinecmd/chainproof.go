package machinecmd

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
)

// chainProof returns the signer chain of the signed-in device key and the links from its root to the key
// (the same chain proof genesisInputsFor reads, PROTOCOL.md 4.1).
func chainProof(ctx context.Context, api *connectapi.ClientWithResponses, key *deviceKey) (policy.SignerChain, []policy.ChainProof, error) {
	resp, err := api.ListDeviceKeysWithResponse(ctx)
	if err != nil {
		return policy.SignerChain{}, nil, err
	}
	if resp.StatusCode() != http.StatusOK {
		return policy.SignerChain{}, nil, apiError(resp.StatusCode(), resp.Body)
	}
	var chain struct {
		UserID         string `json:"userId"`
		ChainRootKeyID string `json:"chainRootKeyId"`
		Items          []struct {
			PublicKey string            `json:"publicKey"`
			Links     []json.RawMessage `json:"links"`
		} `json:"items"`
	}
	if err := json.Unmarshal(resp.Body, &chain); err != nil {
		return policy.SignerChain{}, nil, err
	}
	own, err := key.Pinned()
	if err != nil {
		return policy.SignerChain{}, nil, err
	}
	mine := policy.EncodeBase64URL(own.Public)
	var links []policy.Envelope
	for _, item := range chain.Items {
		if item.PublicKey != mine {
			continue
		}
		for _, raw := range item.Links {
			env, err := policy.DecodeEnvelope(raw)
			if err != nil {
				return policy.SignerChain{}, nil, err
			}
			links = append(links, env)
		}
	}
	return policy.SignerChain{UserID: chain.UserID, RootKeyID: chain.ChainRootKeyID}, []policy.ChainProof{{Links: links}}, nil
}
