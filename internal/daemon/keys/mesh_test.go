//go:build connect2

package keys

import (
	"net/netip"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

func TestMeshKeyLifetime(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	k := MeshKeys{Identity: id}
	addr := netip.MustParseAddr("10.77.1.1")
	now := time.Now().UTC().Truncate(time.Second)
	sk, doc, err := k.Binding("a", id.KeyID(), addr, now)
	if err != nil || sk.Equal(id.X25519Private) {
		t.Fatal("key separation", err)
	}
	pin, err := id.PinnedKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := mesh.VerifyKey(doc, pin, "a", addr, now)
	if err != nil || !b.Matches(addr, [32]byte(sk.PublicKey().Bytes()), now) {
		t.Fatal("invalid binding", err)
	}
	again, _, err := k.Binding("a", id.KeyID(), netip.MustParseAddr("fd68:7375:6c61::101"), b.Expires().Add(-time.Second))
	if err != nil || !again.Equal(sk) {
		t.Fatal("rotated early")
	}
	fresh, _, err := k.Binding("a", id.KeyID(), addr, b.Expires())
	if err != nil || fresh.Equal(sk) || b.Valid(b.Expires()) {
		t.Fatal("expired key reused")
	}
	if _, _, err = k.Binding("a", "other", addr, now); err == nil {
		t.Fatal("accepted foreign enrollment")
	}
}
