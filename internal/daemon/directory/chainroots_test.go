package directory

import (
	"testing"
	"time"
)

// A fresh snapshot's chainRoots name each user's one current root. Everything the directory grants needs it (fails
// closed); only a listed, different root takes the owner's pinned chain away.
func TestChainRootsFromSnapshot(t *testing.T) {
	now := time.Now().UTC()
	c := NewCache(func() time.Time { return now })
	if c.ChainRootCurrent("u1", "sha256:new") || c.ChainRootReplaced("u1", "sha256:old") {
		t.Fatal("a cache without a snapshot answered for a chain root")
	}
	snap := Snapshot{
		Format: 1, Generation: 1, KeyID: "k", IssuedAt: now.Format(time.RFC3339Nano),
		Users:      []User{{ID: "u1", Status: "ACTIVE", PasskeyKeyIDs: []string{"sha256:new"}}},
		ChainRoots: []ChainRoot{{UserID: "u1", RootKeyID: "sha256:new", Generation: 2}},
	}
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
	if !c.ChainRootCurrent("u1", "sha256:new") || c.ChainRootReplaced("u1", "sha256:new") {
		t.Fatal("the listed root is not current")
	}
	if c.ChainRootCurrent("u1", "sha256:old") || !c.ChainRootReplaced("u1", "sha256:old") {
		t.Fatal("a replaced root is still current")
	}
	if c.ChainRootCurrent("u2", "sha256:any") || c.ChainRootReplaced("u2", "sha256:any") {
		t.Fatal("a user the snapshot does not list has a current or replaced root")
	}
	if c.PasskeyBound("u1", "sha256:old") || !c.PasskeyBound("u1", "sha256:new") {
		t.Fatal("Passkey binding does not follow the current root")
	}

	// A stale snapshot grants nothing, and still says which root was replaced.
	now = now.Add(CacheTTL + time.Second)
	if c.ChainRootCurrent("u1", "sha256:new") {
		t.Fatal("a stale snapshot kept the root current")
	}
	if !c.ChainRootReplaced("u1", "sha256:old") {
		t.Fatal("a stale snapshot forgot the replaced root")
	}
}
