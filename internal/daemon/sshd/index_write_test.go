package sshd

import (
	"path/filepath"
	"testing"
	"time"
)

// An idle machine keeps the index it has while its entries last; anything that takes access away is written at once.
func TestWriteIndexOnlyWhenItMatters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index.json")
	now := time.Now()
	index := func(left time.Duration, accounts ...string) Index {
		return Index{Version: IndexVersion, Entries: []IndexEntry{{
			GrantID: "owner", UserID: "u", RootKeyID: "r", Accounts: accounts,
			ValidBefore: now.Add(left).UTC().Format(time.RFC3339),
		}}}
	}
	write := func(idx Index) bool {
		t.Helper()
		changed, err := WriteIndex(path, idx)
		if err != nil {
			t.Fatal(err)
		}
		return changed
	}
	if !write(index(8*time.Minute, "alice")) {
		t.Fatal("the first index was not written")
	}
	if write(index(10*time.Minute, "alice")) {
		t.Fatal("rewritten although the entry lasts past the next refresh")
	}
	if !write(index(5*time.Minute, "alice")) {
		t.Fatal("a shorter expiry must be written at once")
	}
	if !write(index(5*time.Minute, "bob")) {
		t.Fatal("other accounts must be written at once")
	}
	if !write(index(3*time.Minute, "bob")) || !write(index(10*time.Minute, "bob")) {
		t.Fatal("an entry about to end must be renewed")
	}
	if !write(Index{Version: IndexVersion}) {
		t.Fatal("a removed entry must be written at once")
	}
}
