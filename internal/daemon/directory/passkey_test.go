package directory

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// The snapshot's passkeyKeyIds (P1 users[]) bind Passkeys to users: only an active user's listed Passkey is bound,
// and only while the snapshot is fresh.
func TestCachePasskeyBinding(t *testing.T) {
	var u User
	if err := json.Unmarshal([]byte(`{"id":"u1","status":"ACTIVE","passkeyKeyIds":["sha256:aa"]}`), &u); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(u.PasskeyKeyIDs, []string{"sha256:aa"}) {
		t.Fatalf("passkeyKeyIds did not parse: %+v", u)
	}

	clock := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	c := NewCache(func() time.Time { return clock })
	if err := c.Put(Snapshot{Format: 1, Generation: 1, IssuedAt: clock.Format(time.RFC3339Nano), Users: []User{
		{ID: "u1", Status: "ACTIVE", PasskeyKeyIDs: []string{"sha256:aa"}},
		{ID: "u2", Status: "DISABLED", PasskeyKeyIDs: []string{"sha256:bb"}},
		{ID: "u3", Status: "ACTIVE"},
	}, ChainRoots: []ChainRoot{{UserID: "u1", RootKeyID: "sha256:aa"}, {UserID: "u2", RootKeyID: "sha256:bb"}}}); err != nil {
		t.Fatal(err)
	}

	if !c.PasskeyBound("u1", "sha256:aa") {
		t.Fatal("the user's own Passkey is not bound")
	}
	if c.PasskeyBound("u1", "sha256:bb") {
		t.Fatal("another user's Passkey is bound")
	}
	if c.PasskeyBound("u2", "sha256:bb") {
		t.Fatal("an inactive user's Passkey is bound")
	}
	if c.PasskeyBound("u3", "") || c.PasskeyBound("u3", "sha256:aa") {
		t.Fatal("a user with no Passkeys has a bound root")
	}
	if ids, fresh := c.PasskeyKeyIDs("u2"); !fresh || len(ids) != 0 {
		t.Fatalf("inactive user listed Passkeys: %v fresh=%v", ids, fresh)
	}
	if ids, fresh := c.PasskeyKeyIDs("u1"); !fresh || !slices.Equal(ids, []string{"sha256:aa"}) {
		t.Fatalf("PasskeyKeyIDs = %v fresh=%v", ids, fresh)
	}

	clock = clock.Add(CacheTTL + time.Second)
	if c.PasskeyBound("u1", "sha256:aa") {
		t.Fatal("a stale snapshot binds a Passkey")
	}
	if _, fresh := c.PasskeyKeyIDs("u1"); fresh {
		t.Fatal("a stale snapshot reports itself fresh")
	}
}
