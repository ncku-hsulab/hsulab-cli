//go:build connect2

package machinecmd

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
)

func TestMeshIngressReplacement(t *testing.T) {
	m, doc := meshReviewFixture()
	doc.Version, doc.PrevHash = 2, "head"
	m.Services = []connectapi.ServiceView{
		{Name: "web", Port: 8080, Protocol: "HTTP", PublicRoute: true},
		{Name: "docs", Port: 8443, Protocol: "HTTP", PublicRoute: true},
	}
	original := slices.Clone(doc.Grants)
	start := time.Unix(1800000000, 0)
	var flags meshIngressFlags
	cmd := &cobra.Command{}
	flags.register(cmd)
	if err := cmd.ParseFlags([]string{"--gateway-port", "8080", "--gateway-port", "8443", "--terminal-account", "alice", "--terminal-account", "bob"}); err != nil {
		t.Fatal(err)
	}
	if err := flags.apply(&doc, m, start); err != nil {
		t.Fatal(err)
	}
	if len(doc.Grants) != len(original)+2 || !reflect.DeepEqual(doc.Grants[:len(original)], original) {
		t.Fatal("unrelated grants changed")
	}
	gw, term := doc.Grants[len(original)], doc.Grants[len(original)+1]
	want := []docs.Range{{Proto: "TCP", From: 8080, To: 8080}, {Proto: "TCP", From: 8443, To: 8443}}
	if gw.Grantee.Type != "gateway" || gw.Ports.All || len(gw.SSHAccounts) != 0 || !slices.Equal(gw.Ports.Ranges, want) {
		t.Fatal("gateway scope")
	}
	if term.Grantee.Type != "web-terminal" || term.Ports.All || !slices.Equal(term.Ports.Ranges, []docs.Range{{Proto: "TCP", From: 22, To: 22}}) || !slices.Equal(term.SSHAccounts, []string{"alice", "bob"}) {
		t.Fatal("terminal scope")
	}
	later := start.Add(time.Hour)
	if err := (meshIngressFlags{ports: []string{"8443"}, accounts: []string{"alice"}}).apply(&doc, m, later); err != nil {
		t.Fatal(err)
	}
	gw.Ports.Ranges, term.SSHAccounts = want[1:], []string{"alice"}
	if !reflect.DeepEqual(doc.Grants, append(slices.Clone(original), gw, term)) {
		t.Fatal("replacement reset grant identity or duration")
	}
	if err := (meshIngressFlags{clearTerminal: true}).apply(&doc, m, later); err != nil || !reflect.DeepEqual(doc.Grants, append(slices.Clone(original), gw)) {
		t.Fatal("terminal removal affected other grants", err)
	}
	if err := (meshIngressFlags{clearGateway: true}).apply(&doc, m, later); err != nil || !reflect.DeepEqual(doc.Grants, original) {
		t.Fatal("gateway removal affected other grants", err)
	}
}

func TestMeshIngressInvalidInput(t *testing.T) {
	m, doc := meshReviewFixture()
	m.Services = []connectapi.ServiceView{
		{Name: "web", Port: 8080, Protocol: "HTTP", PublicRoute: true},
		{Name: "internal", Port: 8081, Protocol: "HTTP"},
		{Name: "other", Port: 8082, Protocol: "TCP", PublicRoute: true},
		{Name: "removed", Port: 8083, Protocol: "HTTP", PublicRoute: true},
		{Name: "ssh", Port: 22, Protocol: "HTTP", PublicRoute: true},
	}
	m.Reductions = &[]connectapi.Reduction{{Kind: connectapi.ReductionKindUnpublishRoute, Target: "removed"}}
	now := time.Unix(1800000000, 0)
	original := slices.Clone(doc.Grants)
	for _, value := range []string{"", "0", "22", "8081", "8082", "8083", "8084", "65536", "8080-8081", "all", "08080"} {
		if err := (meshIngressFlags{ports: []string{value}}).apply(&doc, m, now); err == nil {
			t.Fatalf("accepted gateway port %q", value)
		}
	}
	for _, flags := range []meshIngressFlags{
		{ports: []string{"8080", "8080"}},
		{ports: []string{"8080"}, clearGateway: true},
		{ports: []string{"8080"}, accounts: []string{""}},
		{accounts: []string{"alice", "alice"}},
		{accounts: []string{"alice,bob"}},
		{accounts: []string{"alice"}, clearTerminal: true},
		{clearGateway: true},
		{clearTerminal: true},
	} {
		if err := flags.apply(&doc, m, now); err == nil || !reflect.DeepEqual(doc.Grants, original) {
			t.Fatal("invalid input accepted or draft partially changed")
		}
	}
	flags := meshIngressFlags{accounts: []string{"alice"}}
	if err := flags.apply(&doc, m, now); err != nil {
		t.Fatal(err)
	}
	end := policy.NewTimestamp(now.Add(time.Hour))
	doc.Grants[len(original)].ExpiresAt = &end
	if err := flags.apply(&doc, m, end.Time); err == nil {
		t.Fatal("expired grant renewed")
	}
}
