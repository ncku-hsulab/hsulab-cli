package machinecmd

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// TestAdminControlsSignVersionsTheMachineAccepts (PROTOCOL.md 12.28): each control of `connect machine admins` is
// one owner-signed version that hsulabd accepts, and each changes only its own field.
func TestAdminControlsSignVersionsTheMachineAccepts(t *testing.T) {
	pc, api, key := enrolledStore(t)
	id := uuid.MustParse(testMachineID)
	steps := []struct {
		name string
		edit func(*policy.MachinePolicy)
		want policy.AdminAccess
	}{
		{"ssh alice", adminSSHEdit([]string{"alice"}, false), policy.AdminAccess{SSH: true, Accounts: []string{"alice"}}},
		{"root on", adminRootEdit(true), policy.AdminAccess{SSH: true, Accounts: []string{"alice"}, Root: true}},
		{"forward on", adminForwardEdit(true), policy.AdminAccess{SSH: true, Accounts: []string{"alice"}, Root: true, Forward: true}},
		{"root off keeps alice and forward", adminRootEdit(false), policy.AdminAccess{SSH: true, Accounts: []string{"alice"}, Forward: true}},
		{"ssh bob keeps forward", adminSSHEdit([]string{"bob"}, false), policy.AdminAccess{SSH: true, Accounts: []string{"bob"}, Forward: true}},
		{"root on again", adminRootEdit(true), policy.AdminAccess{SSH: true, Accounts: []string{"bob"}, Root: true, Forward: true}},
		{"ssh off takes root too", adminSSHEdit(nil, true), policy.AdminAccess{SSH: true, Accounts: []string{}, Forward: true}},
		{"forward off", adminForwardEdit(false), policy.AdminAccess{SSH: true, Accounts: []string{}}},
	}
	for i, s := range steps {
		version, err := editPolicy(context.Background(), api, key, id, func(doc *policy.MachinePolicy) error {
			s.edit(doc)
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if version != uint64(i+2) {
			t.Fatalf("%s: version %d", s.name, version)
		}
		doc, err := pc.store.Policy()
		if err != nil {
			t.Fatal(err)
		}
		got := policy.AdminAccessOf(doc)
		if got.SSH != s.want.SSH || got.Root != s.want.Root || got.Forward != s.want.Forward || !slices.Equal(got.Accounts, s.want.Accounts) {
			t.Fatalf("%s: machine runs %+v, want %+v", s.name, got, s.want)
		}
		if s.want.Root || len(s.want.Accounts) > 0 {
			if !doc.SSH.PortalCert {
				t.Fatalf("%s: Portal certificates stayed off", s.name)
			}
		}
	}
}

// TestRootNeedsTheSSHDReport: root is offered only when the machine's sshd says root may log in.
func TestRootNeedsTheSSHDReport(t *testing.T) {
	for rootLogin, code := range map[string]string{"allowed": "", "refused": "root_login_refused", "": "root_login_unknown"} {
		err := rootReady(adminView{name: "gpu1", rootLogin: rootLogin})
		if (err == nil) != (code == "") || (err != nil && clierr.AsError(err).Code != code) {
			t.Fatalf("rootLogin %q: %v, want %q", rootLogin, err, code)
		}
	}
}

func TestAdminViewState(t *testing.T) {
	for _, c := range []struct {
		v    adminView
		want string
	}{
		{adminView{version: 5, appliedVersion: 5, online: true}, "applied"},
		{adminView{version: 5, appliedVersion: 4, online: true}, "sent"},
		{adminView{version: 5, appliedVersion: 4}, "offline"},
	} {
		if got := c.v.state(); got != c.want {
			t.Fatalf("%+v: %s, want %s", c.v, got, c.want)
		}
	}
}
