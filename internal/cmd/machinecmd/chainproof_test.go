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

// The proof is the longest entry's links (the whole chain to the head), not only the signing key's own links.
func TestFullChainLinksTakesWholeChain(t *testing.T) {
	root := linkJSON(t, "root")
	link1 := linkJSON(t, "one")
	link2 := linkJSON(t, "two")
	items := []chainItem{
		{PublicKey: "a", Links: []json.RawMessage{root}},
		{PublicKey: "b", Links: []json.RawMessage{root, link1, link2}},
		{PublicKey: "c", Links: []json.RawMessage{root, link1}},
	}
	got, err := fullChainLinks(items)
	if err != nil || len(got) != 3 {
		t.Fatalf("fullChainLinks = %d links, %v; want the 3-link head chain", len(got), err)
	}
}

// A chain longer than the protocol limit is refused with a clear message instead of a proof the daemon rejects.
func TestFullChainLinksRefusesOverlongChain(t *testing.T) {
	var links []json.RawMessage
	for range policy.MaxChainLinks + 1 {
		links = append(links, linkJSON(t, "x"))
	}
	_, err := fullChainLinks([]chainItem{{PublicKey: "a", Links: links}})
	if err == nil || !strings.Contains(err.Error(), "上限") {
		t.Fatalf("overlong chain accepted or unclear error: %v", err)
	}
}
