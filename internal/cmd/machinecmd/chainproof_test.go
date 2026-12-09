package machinecmd

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// linkJSON is a canonical envelope with one payload byte, enough for the chain-proof builder (it does not verify
// signatures; the daemon does).
func linkJSON(t *testing.T, tag string) json.RawMessage {
	t.Helper()
	env, err := policy.NewEnvelope([]byte(tag)).Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// The proof is the prefix that proves every active device key (PROTOCOL.md 12.27): not the MACHINE entries after it,
// and not shorter than a key whose proof reaches further (a revocation position).
func TestSignerLinksTakesTheSignerPrefix(t *testing.T) {
	revoked := "2026-12-01T00:00:00Z"
	chain := deviceChain{
		Links: []json.RawMessage{linkJSON(t, "root"), linkJSON(t, "cli"), linkJSON(t, "m1"), linkJSON(t, "m2"), linkJSON(t, "m3")},
		Items: []chainItem{
			{PublicKey: "a", Kind: "PASSKEY", ProofLength: 1},
			{PublicKey: "b", Kind: "CLI", ProofLength: 2},
			{PublicKey: "old", Kind: "CLI", ProofLength: 4, RevokedAt: &revoked},
			{PublicKey: "m", Kind: "MACHINE", ProofLength: 5},
		},
	}
	got, err := signerLinks(chain)
	if err != nil || len(got) != 2 {
		t.Fatalf("signerLinks = %d links, %v; want the 2-link signer prefix", len(got), err)
	}
	chain.Items[0].ProofLength = 4
	if got, err := signerLinks(chain); err != nil || len(got) != 4 {
		t.Fatalf("signerLinks = %d links, %v; want 4 (a key proven past a revocation)", len(got), err)
	}
}

// A chain longer than the protocol limit is refused with a clear message instead of a proof the daemon rejects.
func TestSignerLinksRefusesOverlongChain(t *testing.T) {
	var links []json.RawMessage
	for range policy.MaxChainLinks + 1 {
		links = append(links, linkJSON(t, "x"))
	}
	_, err := signerLinks(deviceChain{Links: links, Items: []chainItem{{PublicKey: "a", Kind: "CLI", ProofLength: len(links)}}})
	if err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("overlong chain accepted or unclear error: %v", err)
	}
}
