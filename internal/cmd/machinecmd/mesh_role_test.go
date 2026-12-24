//go:build connect2

package machinecmd

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

func TestMeshRoleEdit(t *testing.T) {
	for _, f := range []meshRoleFlags{
		{role: "Member"},
		{ports: []string{"TCP:445"}},
		{role: "Member", ports: []string{"445"}},
		{role: "Member", remove: "Member", ports: []string{"all"}},
		{remove: "Member", ports: []string{"all"}},
		{remove: "Member", noIdle: true},
		{noIdle: true},
	} {
		if _, err := f.parse(); err == nil {
			t.Fatalf("accepted %+v", f)
		}
	}
	edit, err := (meshRoleFlags{role: "Member", ports: []string{"TCP:445"}}).parse()
	if err != nil {
		t.Fatal(err)
	}
	edit.id = uuid.NewString()
	_, doc := meshReviewFixture()
	before, now := slices.Clone(doc.Grants), time.Unix(1800000000, 0)
	if err := edit.apply(&doc, now); err != nil {
		t.Fatal(err)
	}
	g := doc.Grants[len(before)]
	if !reflect.DeepEqual(doc.Grants[:len(before)], before) || g.Grantee != (docs.Grantee{Type: "role", ID: edit.id}) || meshAccess(g) != "TCP 445" || len(g.SSHAccounts) != 0 || g.IdleExpiry != 30 {
		t.Fatalf("role grant: %+v", g)
	}
	// Changing the ports keeps the grant, and an unset flag changes nothing.
	edit.ports = docs.Ports{All: true}
	if err := edit.apply(&doc, now.Add(time.Hour)); err != nil || doc.Grants[len(before)].ID != g.ID || !doc.Grants[len(before)].Ports.All {
		t.Fatal("port change replaced the grant", err)
	}
	// The idle expiry goes away on request, on the same grant, and a later port change does not bring it back.
	for _, noIdle := range []bool{true, false} {
		edit.noIdle = noIdle
		if err := edit.apply(&doc, now); err != nil || doc.Grants[len(before)].ID != g.ID || doc.Grants[len(before)].IdleExpiry != 0 {
			t.Fatalf("idle expiry with noIdle=%v: %+v, %v", noIdle, doc.Grants[len(before)], err)
		}
	}
	fresh := meshGrantEdit{kind: "role", id: uuid.NewString(), ports: edit.ports, noIdle: true}
	added := docs.Policy{}
	if err := fresh.apply(&added, now); err != nil || added.Grants[0].IdleExpiry != 0 {
		t.Fatalf("new grant kept its idle expiry: %+v, %v", added.Grants, err)
	}
	if err := (meshGrantEdit{kind: "role"}).apply(&doc, now); err != nil || len(doc.Grants) != len(before)+1 {
		t.Fatal("an empty edit changed the policy", err)
	}
	if err := (meshGrantEdit{kind: "role", id: edit.id, remove: true}).apply(&doc, now); err != nil || !reflect.DeepEqual(doc.Grants, before) {
		t.Fatal("removal touched other grants", err)
	}
}

func TestMatchRole(t *testing.T) {
	member, website := directoryRole{uuid.NewString(), "Member"}, directoryRole{uuid.NewString(), "Website member"}
	if got, err := matchRole([]directoryRole{website, member}, "member"); err != nil || got != member {
		t.Fatalf("got %+v, %v", got, err)
	}
	for _, roles := range [][]directoryRole{nil, {website}, {member, {uuid.NewString(), "member"}}, {{"not-an-id", "Member"}}} {
		if _, err := matchRole(roles, "Member"); clierr.AsError(err).Code != "role_not_found" {
			t.Fatalf("%+v: %v", roles, err)
		}
	}
}

func TestJoinsWithDefaults(t *testing.T) {
	_, reviewed := meshReviewFixture()
	owner := reviewed.Grants[0]
	doc := func(version uint64, grants ...docs.Grant) docs.Policy {
		return docs.Policy{Version: version, Grants: grants}
	}
	if !joinsWithDefaults(doc(1)) || !joinsWithDefaults(doc(1, owner)) {
		t.Fatal("the defaults need a review")
	}
	ssh := owner
	ssh.SSHAccounts = []string{"alice"}
	for _, d := range []docs.Policy{doc(2, owner), doc(1, ssh), doc(1, owner, owner), doc(1, reviewed.Grants[1]), reviewed} {
		if joinsWithDefaults(d) {
			t.Fatalf("signed without a review: %+v", d.Grants)
		}
	}
}
