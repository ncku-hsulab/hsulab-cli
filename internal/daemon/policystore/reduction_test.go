package policystore

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// A reduction denies at once and survives a restart; a signed version does not clear it by its issuedAt. The overlay
// follows the relay: ReplaceReductions makes it the relay's set in force, ClearReductions lifts it (PROTOCOL.md 12.20).
func TestReductionOverlayFollowsTheRelay(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	path := filepath.Join(t.TempDir(), "p.json")
	st := openStore(t, path, nil)
	v1 := owner.approval(t, baseDoc(owner, 1, "", now.Add(-time.Hour)))
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, now); err != nil {
		t.Fatal(err)
	}
	grant := policy.Grant{ID: g1ID, Grantee: policy.Grantee{Type: "user", ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", ChainRootKeyID: testRoot}, Permissions: []string{"FORWARD"}, SSHAccounts: []string{}}
	doc2 := baseDoc(owner, 2, headOf(t, v1), now.Add(-time.Hour))
	doc2.Grants = []policy.Grant{grant}
	if _, err := st.Accept(owner.envelope(t, doc2), now); err != nil {
		t.Fatal(err)
	}
	who := Requester{UserID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", RootKeyID: testRoot}
	forward := Target{Service: "db", Port: 5432, GrantID: g1ID}
	if d := st.Authorize(now, who, KindForward, forward); !d.Allowed {
		t.Fatalf("baseline refused: %s", d.Reason)
	}

	reduction := Reduction{Seq: 1, Kind: "remove_service", Target: "db", ServerTime: now}
	seq, err := st.ApplyReductions([]Reduction{reduction})
	if err != nil || seq != 1 {
		t.Fatalf("apply: seq=%d err=%v", seq, err)
	}
	if d := st.Authorize(now, who, KindForward, forward); d.Allowed || d.Reason != "reduced:remove_service" {
		t.Fatalf("reduced service allowed: %+v", d)
	}
	// Replaying seq 1 changes nothing, and the overlay survives a restart.
	if _, err := st.ApplyReductions([]Reduction{{Seq: 1, Kind: "remove_service", Target: "other", ServerTime: now}}); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, path, nil)
	if d := reopened.Authorize(now, who, KindForward, forward); d.Allowed {
		t.Fatal("overlay lost on restart")
	}
	// A version dated after the reduction does not clear it by itself: only the relay's word does.
	doc3 := baseDoc(owner, 3, headOf(t, owner.envelope(t, doc2)), now.Add(time.Minute))
	doc3.Grants = []policy.Grant{grant}
	if _, err := reopened.Accept(owner.envelope(t, doc3), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if d := reopened.Authorize(now, who, KindForward, forward); d.Allowed {
		t.Fatal("a version's issuedAt cleared the reduction")
	}
	// The relay's catch-up still lists it: it stays.
	if err := reopened.ReplaceReductions([]Reduction{reduction}); err != nil {
		t.Fatal(err)
	}
	if d := reopened.Authorize(now, who, KindForward, forward); d.Allowed {
		t.Fatal("a reduction in force was lifted")
	}
	// Connect cleared it: the next catch-up no longer lists it.
	if err := reopened.ReplaceReductions(nil); err != nil {
		t.Fatal(err)
	}
	if d := reopened.Authorize(now, who, KindForward, forward); !d.Allowed {
		t.Fatalf("cleared reduction still in force: %s", d.Reason)
	}
	// A version accepted at feed seq 4 clears exactly the reductions before it (Policy.feed_seq): seq 2 goes, seq 5
	// (accepted after the version) stays.
	disableSSH := Reduction{Seq: 5, Kind: "disable_ssh", ServerTime: now}
	if _, err := reopened.ApplyReductions([]Reduction{{Seq: 2, Kind: "remove_service", Target: "db", ServerTime: now}, disableSSH}); err != nil {
		t.Fatal(err)
	}
	if err := reopened.ClearReductionsBefore(4); err != nil {
		t.Fatal(err)
	}
	if d := reopened.Authorize(now, who, KindForward, forward); !d.Allowed {
		t.Fatalf("a reduction before the version is still in force: %s", d.Reason)
	}
	if d := reopened.Authorize(now, who, KindSSH, Target{GrantID: GrantOwner}); d.Allowed || d.Reason != "reduced:disable_ssh" {
		t.Fatalf("a reduction after the version was lifted: %+v", d)
	}
	// The mark survives a restart, and a replay never brings back a superseded reduction.
	again := openStore(t, path, nil)
	if err := again.ReplaceReductions([]Reduction{{Seq: 3, Kind: "remove_service", Target: "db", ServerTime: now}, disableSSH}); err != nil {
		t.Fatal(err)
	}
	if d := again.Authorize(now, who, KindForward, forward); !d.Allowed {
		t.Fatalf("a replay restored a superseded reduction: %s", d.Reason)
	}
	// feed_seq 0 (a version the relay loaded from its snapshot) clears nothing.
	if err := again.ClearReductionsBefore(0); err != nil {
		t.Fatal(err)
	}
	if d := again.Authorize(now, who, KindSSH, Target{GrantID: GrantOwner}); d.Allowed {
		t.Fatal("feed_seq 0 cleared a reduction")
	}
	// Old sequence numbers stay dead.
	if _, err := again.ApplyReductions([]Reduction{reduction}); err != nil {
		t.Fatal(err)
	}
	if d := again.Authorize(now, who, KindForward, forward); !d.Allowed {
		t.Fatal("replayed reduction re-applied")
	}
}

func TestReductionKindsRejectUnknown(t *testing.T) {
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	if _, err := st.ApplyReductions([]Reduction{{Seq: 1, Kind: "delete_everything"}}); err == nil {
		t.Fatal("unknown reduction kind accepted")
	}
}

// disable_portal_cert turns off Portal-certificate logins only: the SSH tunnel stays open. disable_ssh
// closes the tunnel. remove_grantee_account targets one grantee's account and nothing else.
func TestReductionKindsScopeSSHDecisions(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	v1 := owner.approval(t, baseDoc(owner, 1, "", now.Add(-time.Hour)))
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, now); err != nil {
		t.Fatal(err)
	}
	bob := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	carol := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	grant := policy.Grant{ID: g1ID, Grantee: policy.Grantee{Type: "user", ID: bob, ChainRootKeyID: testRoot}, Permissions: []string{"SSH"}, SSHAccounts: []string{"alice"}}
	doc2 := baseDoc(owner, 2, headOf(t, v1), now.Add(-time.Hour))
	doc2.Grants = []policy.Grant{grant}
	if _, err := st.Accept(owner.envelope(t, doc2), now); err != nil {
		t.Fatal(err)
	}
	ownerReq := Requester{UserID: owner.userID, RootKeyID: owner.pin.ID, Owner: true}
	tunnel := Target{GrantID: GrantOwner}
	bobReq := Requester{UserID: bob, RootKeyID: testRoot}
	bobAlice := Target{GrantID: g1ID, Account: "alice"}
	if !st.Authorize(now, ownerReq, KindSSH, tunnel).Allowed || !st.Authorize(now, bobReq, KindSSH, bobAlice).Allowed {
		t.Fatal("baseline refused")
	}

	if _, err := st.ApplyReductions([]Reduction{{Seq: 1, Kind: "disable_portal_cert", ServerTime: now}}); err != nil {
		t.Fatal(err)
	}
	if !st.PortalCertDisabled() {
		t.Fatal("disable_portal_cert not reported")
	}
	if d := st.Authorize(now, ownerReq, KindSSH, tunnel); !d.Allowed {
		t.Fatalf("disable_portal_cert closed the SSH tunnel: %s", d.Reason)
	}

	// remove_grantee_account for carol leaves bob alone; the right target removes bob's alice.
	if _, err := st.ApplyReductions([]Reduction{{Seq: 2, Kind: "remove_grantee_account", Target: carol + ":alice", ServerTime: now}}); err != nil {
		t.Fatal(err)
	}
	if d := st.Authorize(now, bobReq, KindSSH, bobAlice); !d.Allowed {
		t.Fatalf("another grantee's reduction matched bob: %s", d.Reason)
	}
	if _, err := st.ApplyReductions([]Reduction{{Seq: 3, Kind: "remove_grantee_account", Target: bob + ":alice", ServerTime: now}}); err != nil {
		t.Fatal(err)
	}
	if d := st.Authorize(now, bobReq, KindSSH, bobAlice); d.Allowed || d.Reason != "reduced:remove_grantee_account" {
		t.Fatalf("remove_grantee_account not applied: %+v", d)
	}

	if _, err := st.ApplyReductions([]Reduction{{Seq: 4, Kind: "disable_ssh", ServerTime: now}}); err != nil {
		t.Fatal(err)
	}
	if d := st.Authorize(now, ownerReq, KindSSH, tunnel); d.Allowed || d.Reason != "reduced:disable_ssh" {
		t.Fatalf("disable_ssh did not close the tunnel: %+v", d)
	}
}

func TestReductionTargetShapeIsChecked(t *testing.T) {
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	for _, bad := range []Reduction{
		{Seq: 1, Kind: "remove_service"},
		{Seq: 1, Kind: "unpublish_route", Target: ""},
		{Seq: 1, Kind: "remove_grantee_account", Target: "just-an-account"},
		{Seq: 1, Kind: "remove_grantee_account", Target: ":alice"},
		{Seq: 1, Kind: "disable_ssh", Target: "x"},
	} {
		if _, err := st.ApplyReductions([]Reduction{bad}); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}
