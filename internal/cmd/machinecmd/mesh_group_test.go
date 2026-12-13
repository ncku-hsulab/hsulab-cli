//go:build connect2

package machinecmd

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

func TestMeshGroupFlags(t *testing.T) {
	id := uuid.NewString()
	for _, flags := range [][]string{{"--remove-group", id, "--group", id}, {"--remove-group", id, "--group", id, "--group-port", "TCP:443"}, {"--remove-group", id, "--group-port", "all"}} {
		cmd, _, err := NewConnectCmd(&cmdutil.Factory{}).Find([]string{"mesh"})
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.ParseFlags(flags); err != nil {
			t.Fatal(err)
		}
		if cmd.ValidateFlagGroups() == nil {
			t.Fatalf("accepted %v", flags)
		}
	}
	for _, args := range [][]string{{}, {"all", "TCP:22"}, {"all", "all"}, {"TCP:65536"}, {"UDP:1-65536"}, {"TCP:0"}, {"TCP:01"}, {"tcp:-1"}, {"UDP:10-1"}, {"UDP:1-"}, {"TCP:1-2-3"}, {"TCP:1,UDP:2"}, {"TCP: 1"}, {"ICMP:1"}, {"22"}, {""}} {
		if _, err := groupPorts(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	for _, group := range [][]string{nil, {""}, {"name"}, {uuid.Nil.String()}, {id, id}} {
		if _, err := (meshGroupFlags{group: group, ports: []string{"all"}}).parse(); err == nil {
			t.Fatalf("accepted group %v", group)
		}
	}
}

func TestMeshGroupDefaultPorts(t *testing.T) {
	id := uuid.NewString()
	cmd, _, err := NewConnectCmd(&cmdutil.Factory{}).Find([]string{"mesh"})
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.ParseFlags([]string{"--group", id}); err != nil {
		t.Fatal(err)
	}
	if err := cmd.ValidateFlagGroups(); err != nil {
		t.Fatal(err)
	}
	edit, err := (meshGroupFlags{group: []string{id}}).parse()
	if err != nil {
		t.Fatal(err)
	}
	_, doc := meshReviewFixture()
	now := time.Unix(1800000000, 0)
	i := len(doc.Grants)
	if err := edit.apply(&doc, now); err != nil {
		t.Fatal(err)
	}
	g := &doc.Grants[i]
	if !g.Ports.All || len(g.SSHAccounts) != 0 || g.IdleExpiry != 30 {
		t.Fatal("new group should allow all network ports without granting SSH")
	}
	for _, ports := range []docs.Ports{{}, {Ranges: []docs.Range{{Proto: "TCP", From: 22, To: 22}}}} {
		g.Ports = ports
		if len(ports.Ranges) > 0 {
			g.SSHAccounts = []string{"alice"}
		}
		before := slices.Clone(doc.Grants)
		if err := edit.apply(&doc, now.Add(time.Hour)); err != nil || !reflect.DeepEqual(doc.Grants, before) {
			t.Fatal("omitting ports changed existing access", err)
		}
	}
}

func TestMeshGroupEdit(t *testing.T) {
	_, doc := meshReviewFixture()
	original := slices.Clone(doc.Grants)
	now := time.Unix(1800000000, 0)
	id := uuid.NewString()
	edit, err := (meshGroupFlags{group: []string{strings.ToUpper(id)}, ports: []string{"TCP:8080", "udp:1-65535"}}).parse()
	if err != nil {
		t.Fatal(err)
	}
	if err = edit.apply(&doc, now); err != nil {
		t.Fatal(err)
	}
	i := len(original)
	g := doc.Grants[i]
	if !reflect.DeepEqual(doc.Grants[:i], original) || g.Grantee.Type != "group" || g.Grantee.ID != id || g.IdleExpiry != 30 || len(g.SSHAccounts) != 0 || meshAccess(g) != "TCP 8080, UDP 1-65535" || !g.StartsAt.Equal(now) {
		t.Fatal("new group changed other grants or scope")
	}
	if _, err = uuid.Parse(g.ID); err != nil {
		t.Fatal(err)
	}
	wide, err := (meshGroupFlags{group: []string{id}, ports: []string{"all"}}).parse()
	if err != nil {
		t.Fatal(err)
	}
	end := policy.NewTimestamp(now.Add(72 * time.Hour))
	doc.Grants[i].DeviceKey = "specific"
	doc.Grants[i].ExpiresAt = &end
	want := doc.Grants[i]
	want.Ports = docs.Ports{All: true}
	if err = wide.apply(&doc, now.Add(time.Hour)); err != nil || !reflect.DeepEqual(doc.Grants[i], want) {
		t.Fatal("port change reset grant or added SSH", err)
	}
	doc.Grants[i].SSHAccounts = []string{"alice"}
	before := slices.Clone(doc.Grants)
	if err = edit.apply(&doc, now); err == nil || !reflect.DeepEqual(doc.Grants, before) {
		t.Fatal("removed existing SSH implicitly")
	}
	keep := edit
	keep.ports = docs.Ports{Ranges: []docs.Range{{Proto: "TCP", From: 20, To: 23}}}
	if err = keep.apply(&doc, now); err != nil || !slices.Equal(doc.Grants[i].SSHAccounts, []string{"alice"}) {
		t.Fatal("lost SSH accounts", err)
	}
	if err = wide.apply(&doc, end.Add(time.Hour)); err == nil {
		t.Fatal("edited expired grant")
	}
	doc.Grants = append(doc.Grants, g)
	before = slices.Clone(doc.Grants)
	if err = wide.apply(&doc, now); err == nil || !reflect.DeepEqual(doc.Grants, before) {
		t.Fatal("changed ambiguous group grants")
	}
	remove, err := (meshGroupFlags{remove: []string{id}}).parse()
	if err != nil {
		t.Fatal(err)
	}
	if err = remove.apply(&doc, now); err != nil || !reflect.DeepEqual(doc.Grants, original) {
		t.Fatal("removal affected other grants", err)
	}
	if err = remove.apply(&doc, now); err == nil {
		t.Fatal("accepted missing group")
	}
	later := now.Add(48 * time.Hour)
	if err = edit.apply(&doc, later); err != nil || doc.Grants[i].ID == g.ID || !doc.Grants[i].StartsAt.Equal(later) {
		t.Fatal("reused retired grant", err)
	}
}
