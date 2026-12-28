//go:build connect2

package machinecmd

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
	"github.com/ncku-hsulab/hsulab-cli/internal/iostreams"

	"github.com/google/uuid"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func personalFixture(t *testing.T) *gatewayRun {
	t.Helper()
	g := newGatewayRun(t)
	doc, err := g.store.Policy()
	if err != nil {
		t.Fatal(err)
	}
	owner := uuid.MustParse(doc.OwnerUserID)
	g.machine.OwnerUserId = &owner
	g.machine.MachineKeyId = &doc.MachineKeyID
	g.machine.PolicyVersion = 1
	g.machine.Mine = true
	return g
}

func TestPersonalAccess(t *testing.T) {
	g := personalFixture(t)
	accounts := []string{"alice"}
	ports, err := personalPorts(accounts, []string{"TCP:8000", "UDP:53"})
	if err != nil {
		t.Fatal(err)
	}
	never := func(context.Context) (*deviceKey, error) { t.Fatal("unexpected signing"); return nil, nil }
	run := func(apply bool, sign signerKey) personalResult {
		result, err := personalAccess(t.Context(), g.api, g.machine.Id, accounts, ports, "", apply, sign)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if r := run(false, never); r.Status != "preview" || !r.MeshChange || !r.PolicyChange || g.uploads != 0 || g.versions != 0 {
		t.Fatal(r)
	}
	if r := run(true, g.signer); r.Status != "submitted" || g.uploads != 1 || g.versions != 1 {
		t.Fatal(r)
	}
	doc, err := g.store.Policy()
	if err != nil {
		t.Fatal(err)
	}
	if !doc.SSH.Enabled || !doc.SSH.PortalCert || !reflect.DeepEqual(policy.MappedSSHAccounts(doc, doc.OwnerUserID, doc.Signers[0].RootKeyID), accounts) || len(doc.AdminsAllowed.SSHAccounts) != 0 {
		t.Fatal("wrong login policy")
	}
	grant := g.mesh.Grants[0]
	if grant.Ports.All || !reflect.DeepEqual(grant.Ports.Ranges, ports) || !reflect.DeepEqual(grant.SSHAccounts, accounts) {
		t.Fatal(grant)
	}
	g.machine.PolicyVersion = 2
	if r := run(true, never); r.Status != "unchanged" {
		t.Fatal(r)
	}
	r, err := personalAccess(t.Context(), g.api, g.machine.Id, []string{"bob"}, ports, "alice", true, g.signer)
	if err != nil || !r.PolicyChange || !r.MeshChange || !reflect.DeepEqual(r.Accounts, []string{"bob"}) {
		t.Fatal(r, err)
	}
	if len(g.mesh.Grants) != 2 || g.mesh.Grants[1].Grantee.Type != "web-terminal" || !reflect.DeepEqual(g.mesh.Grants[1].SSHAccounts, []string{"bob"}) {
		t.Fatal("stale terminal grant")
	}
	updated, err := g.store.Policy()
	if err != nil || !reflect.DeepEqual(policy.MappedSSHAccounts(updated, updated.OwnerUserID, updated.Signers[0].RootKeyID), []string{"bob"}) {
		t.Fatal("stale owner mapping", err)
	}
	g.machine.Mine = false
	if _, err := personalAccess(t.Context(), g.api, g.machine.Id, accounts, ports, "", true, never); err == nil {
		t.Fatal("accepted another owner")
	}
}

func TestPersonalRefusals(t *testing.T) {
	for _, account := range []string{"root", "daemon", "other user", "_svc", ""} {
		if _, err := personalPorts([]string{account}, nil); err == nil {
			t.Fatal(account)
		}
	}
	for _, port := range []string{"all", "TCP:22", "TCP:1-65535", "UDP:0", "bad"} {
		if _, err := personalPorts(nil, []string{port}); err == nil {
			t.Fatal(port)
		}
	}
	for _, change := range []func(*gatewayRun){
		func(g *gatewayRun) { g.machine.Sshd = &connectapi.SshdStatus{LoginAccounts: &[]string{"bob"}} },
		func(g *gatewayRun) { g.changed = true },
		func(g *gatewayRun) { g.revoked = true },
		func(g *gatewayRun) { g.machine.Kind = "LAB" },
		func(g *gatewayRun) { id := uuid.New(); g.machine.OwnerUserId = &id },
		func(g *gatewayRun) { g.joined(); g.mesh.Grants[0].DeviceKey = "specific" },
	} {
		g := personalFixture(t)
		change(g)
		if _, err := personalAccess(t.Context(), g.api, g.machine.Id, []string{"alice"}, []docs.Range{gatewayRange(22)}, "", true, g.signer); err == nil || g.uploads != 0 {
			t.Fatal("unsafe change")
		}
	}
}

func TestPersonalPortPreservesOtherGrants(t *testing.T) {
	g := personalFixture(t)
	g.joined()
	g.mesh.Grants[0].Ports = docs.Ports{Ranges: []docs.Range{gatewayRange(8000)}}
	old := g.mesh.Grants[1]
	result, err := personalAccess(t.Context(), g.api, g.machine.Id, nil, []docs.Range{gatewayRange(9000)}, "", true, g.signer)
	if err != nil || g.uploads != 0 || !result.MeshChange || !reflect.DeepEqual(old, g.mesh.Grants[1]) || len(result.Ports.Ranges) != 2 {
		t.Fatal(result, err)
	}
}

func TestPersonalPartialRetry(t *testing.T) {
	g := personalFixture(t)
	g.conflictMesh = true
	run := func() (personalResult, error) {
		return personalAccess(t.Context(), g.api, g.machine.Id, []string{"alice"}, []docs.Range{gatewayRange(22)}, "", true, g.signer)
	}
	if _, err := run(); err == nil || g.uploads != 1 || g.versions != 0 {
		t.Fatal("expected a pending mesh edit", err)
	}
	g.machine.PolicyVersion = 2
	r, err := run()
	if err != nil || r.PolicyChange || !r.MeshChange || g.uploads != 1 || g.versions != 1 {
		t.Fatal(r, err)
	}
}

func TestPersonalEnrollmentFinishesLocally(t *testing.T) {
	for _, login := range []string{"alice", ""} {
		t.Run("login-"+login, func(t *testing.T) {
			g := personalFixture(t)
			home := t.TempDir()
			env := cmdtest.New(t, nil, nil)
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			if err := finishPersonal(t.Context(), env.Factory, g.api, g.key, testMachineID, login); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
			if err != nil || len(data) == 0 {
				t.Fatal("missing SSH configuration", err)
			}
			grant := g.mesh.Grants[0]
			if grant.Ports.All || g.versions != 1 {
				t.Fatal(grant)
			}
			if login == "" {
				if len(grant.Ports.Ranges) != 0 || g.uploads != 0 {
					t.Fatal("unexpected inbound access")
				}
			} else if !reflect.DeepEqual(grant.Ports.Ranges, []docs.Range{gatewayRange(22)}) || !reflect.DeepEqual(grant.SSHAccounts, []string{login}) || g.uploads != 1 {
				t.Fatal(grant)
			}
		})
	}
}

func TestPersonalChooseLogin(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	f := cmdtest.New(t, nil, nil).Factory
	names := []string{"alice", "bob"}
	if got, err := chooseLogin(t.Context(), f, "alice", names); err != nil || got != "alice" {
		t.Fatal(got, err)
	}
	if _, err := chooseLogin(t.Context(), f, "missing", names); err == nil {
		t.Fatal("silently chose a different user")
	}
	streams, feed := iostreams.NewFeeder()
	defer feed.End()
	f.IOStreams = streams
	done := make(chan error, 1)
	go func() { done <- feed.Answer("找不到對應帳號", "3") }()
	got, err := chooseLogin(t.Context(), f, "missing", names)
	if promptErr := <-done; promptErr != nil || err != nil || got != "bob" {
		t.Fatal(promptErr, err, got)
	}
}

func TestPersonalSSHConsent(t *testing.T) {
	t.Setenv("CI", "")
	t.Setenv("HSULAB_NO_TTY", "")
	for _, tc := range []struct {
		answer   string
		up, want bool
	}{{"yes", false, true}, {"", false, false}, {"n", false, false}, {"offline", false, false}, {"online", true, false}} {
		t.Run("answer-"+tc.answer, func(t *testing.T) {
			streams, _, _, _ := iostreams.Test()
			started := false
			check := func(context.Context) error {
				if tc.up || started {
					return nil
				}
				return os.ErrNotExist
			}
			start := func(context.Context, *iostreams.IOStreams) error { started = true; return nil }
			done := make(chan error, 1)
			if tc.answer != "offline" && !tc.up {
				tty, feed := iostreams.NewFeeder()
				defer feed.End()
				streams = tty
				go func() { done <- feed.Answer("區網", tc.answer) }()
			} else {
				done <- nil
			}
			err := checkPersonalSSH(t.Context(), streams, "alice", check, start)
			if promptErr := <-done; promptErr != nil || err != nil || started != tc.want {
				t.Fatal(promptErr, err, started)
			}
		})
	}
}
