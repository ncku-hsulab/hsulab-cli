package sshd

import (
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// labDir is a fresh directory with a fixed administrator set.
type labDir struct {
	admins []string
	until  time.Time
}

// FreshUntil: the lab directory is fresh for an hour.
func (d labDir) FreshUntil() (time.Time, bool) { return time.Now().Add(time.Hour), true }

func (d labDir) Member(id string) ([]string, bool, bool) {
	return nil, slices.Contains(d.admins, id), true
}

func (d labDir) Admins() ([]string, time.Time, bool) { return d.admins, d.until, !d.until.IsZero() }

// PasskeyBound trusts every root: these tests cover administrator rights, not Passkey binding (policystore does).
func (d labDir) PasskeyBound(string, string) bool { return true }

func (d labDir) PasskeyKeyIDs(string) ([]string, bool) { return nil, !d.until.IsZero() }

func labPolicy(doc *policy.MachinePolicy) {
	doc.Kind = "LAB"
	doc.AdminsAllowed = policy.AdminsAllowed{SSHAccounts: []string{"root"}}
}

// TestLabIndex covers lab machines (2026-12-08): current administrators get root through the "admin"
// pseudo-grant with an expiry tied to the directory snapshot, a signer who is no longer an administrator
// keeps no owner entry, and without a fresh directory no administrator is listed.
func TestLabIndex(t *testing.T) {
	noGrants := func(owner) []policy.Grant { return []policy.Grant{} }
	until := time.Now().Add(5 * time.Minute)
	const otherAdmin = "6c9d4d0e-2b6f-4d55-9b7a-3d1e2f4a5b6c"

	w := newWorld(t, sshOn, noGrants, labPolicy)
	w.store.SetDirectory(labDir{admins: []string{w.owner.userID, otherAdmin}, until: until})
	idx, err := BuildIndex(w.store, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	admins := map[string]IndexEntry{}
	sawOwner := false
	for _, e := range idx.Entries {
		switch e.GrantID {
		case policystore.GrantAdmin:
			admins[e.UserID] = e
		case policystore.GrantOwner:
			sawOwner = true
		}
	}
	if len(admins) != 2 || !sawOwner {
		t.Fatalf("entries %+v", idx.Entries)
	}
	e := admins[otherAdmin]
	if !slices.Equal(e.Accounts, []string{"root"}) || e.ValidBefore != until.UTC().Format(time.RFC3339) {
		t.Fatalf("admin entry %+v", e)
	}
	keyID := otherAdmin + ":admin:sha256:abc"
	if got, _ := Decide(idx, keyID, "root", time.Now(), carrierFor(keyID, "")); !slices.Equal(got, []string{"root"}) {
		t.Fatalf("admin root refused: %v", got)
	}
	if got, code := Decide(idx, keyID, "root", until.Add(time.Second), carrierFor(keyID, "")); got != nil || code != ReasonExpired {
		t.Fatalf("stale admin entry allowed: %v %s", got, code)
	}
	if got, _ := Decide(idx, "7f000000-0000-4000-8000-000000000001:admin:sha256:abc", "root", time.Now(), Carrier{Reason: ReasonNoTunnel}); got != nil {
		t.Fatalf("non-admin allowed: %v", got)
	}

	// The enrolling signer is no longer an administrator: no owner entry, no admin entry.
	w.store.SetDirectory(labDir{admins: []string{otherAdmin}, until: until})
	idx, _ = BuildIndex(w.store, time.Now())
	for _, e := range idx.Entries {
		if e.UserID == w.owner.userID {
			t.Fatalf("former admin still listed: %+v", e)
		}
	}
	if req := w.requester(t); req.Owner {
		t.Fatal("former admin is still the owner of a lab machine")
	}

	// No fresh directory: nobody is an administrator.
	w.store.SetDirectory(labDir{})
	idx, _ = BuildIndex(w.store, time.Now())
	if len(idx.Entries) != 0 {
		t.Fatalf("entries without a directory %+v", idx.Entries)
	}
}
