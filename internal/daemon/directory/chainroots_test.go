package directory

import (
	"testing"
	"time"
)

// A snapshot that names a chain root for a user accepts only that root for the user's chains; without an entry every
// root keeps the rule before chainRoots existed.
func TestChainRootsFromSnapshot(t *testing.T) {
	now := time.Now().UTC()
	c := NewCache(func() time.Time { return now })
	snap := Snapshot{
		Format: 1, Generation: 1, KeyID: "k", IssuedAt: now.Format(time.RFC3339Nano),
		Users:      []User{{ID: "u1", Status: "ACTIVE", PasskeyKeyIDs: []string{"sha256:new"}}},
		ChainRoots: []ChainRoot{{UserID: "u1", RootKeyID: "sha256:new", Generation: 2}},
	}
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
	if !c.ChainRootAllowed("u1", "sha256:new") {
		t.Fatal("the listed root was refused")
	}
	if c.ChainRootAllowed("u1", "sha256:old") {
		t.Fatal("a replaced root was allowed")
	}
	if !c.ChainRootAllowed("u2", "sha256:any") {
		t.Fatal("a user without an entry was refused")
	}
	if c.PasskeyBound("u1", "sha256:old") {
		t.Fatal("a replaced root is still bound as a Passkey")
	}
}

// A snapshot without chainRoots (before the rollout) changes nothing.
func TestSnapshotWithoutChainRootsKeepsTheRule(t *testing.T) {
	now := time.Now().UTC()
	c := NewCache(func() time.Time { return now })
	snap := Snapshot{
		Format: 1, Generation: 1, KeyID: "k", IssuedAt: now.Format(time.RFC3339Nano),
		Users: []User{{ID: "u1", Status: "ACTIVE", PasskeyKeyIDs: []string{"sha256:a"}}},
	}
	if err := c.Put(snap); err != nil {
		t.Fatal(err)
	}
	if !c.ChainRootAllowed("u1", "sha256:a") || !c.PasskeyBound("u1", "sha256:a") {
		t.Fatal("a snapshot without chainRoots changed the rule")
	}
}
