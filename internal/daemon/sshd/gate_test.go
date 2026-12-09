package sshd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// checkGolden compares got with the file at path. UPDATE_GOLDEN=1 rewrites the file.
func checkGolden(t *testing.T, path string, got []byte) {
	t.Helper()
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden %s: %v (run with UPDATE_GOLDEN=1)", path, err)
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("%s differs from golden:\n--- want\n%s\n--- got\n%s", filepath.Base(path), want, got)
	}
}

func sshFixture(o owner) policy.SSHPolicy { return sshOn(o) }

// otherDeviceKeyID is a device key ID that is not the test device's.
var otherDeviceKeyID = policy.KeyIDFor(make([]byte, 32))

func grantAlice(o owner) []policy.Grant {
	return []policy.Grant{userGrant(fxGrantID, o, []string{"alice"}, "")}
}

func TestGateTunnelDecisions(t *testing.T) {
	w := newWorld(t, sshFixture, grantAlice)
	gate := Gate{Policy: w.store}
	req := w.requester(t)
	now := time.Now()

	if got := gate.Port(); got != 22 {
		t.Fatalf("port = %d, want 22", got)
	}
	if err := gate.Allow(now, req, policystore.GrantOwner, "alice"); err != nil {
		t.Fatalf("owner tunnel refused: %v", err)
	}
	if err := gate.Allow(now, req, fxGrantID, "alice"); err != nil {
		t.Fatalf("granted tunnel refused: %v", err)
	}
	if err := gate.Allow(now, req, fxGrantID2, "alice"); err == nil {
		t.Fatal("unknown grant accepted")
	}
	if err := gate.Allow(now, req, "", "alice"); err == nil {
		t.Fatal("tunnel without a grant accepted")
	}
}

func TestGateRefusalsAndOverlay(t *testing.T) {
	cases := []struct {
		name   string
		sshFor func(o owner) policy.SSHPolicy
		grants func(o owner) []policy.Grant
		setup  func(t *testing.T, w world)
		grant  string
		want   string // reason substring; empty means allowed
	}{
		{
			name: "ssh disabled", sshFor: func(owner) policy.SSHPolicy { return policy.SSHPolicy{} },
			grants: grantAlice, grant: fxGrantID, want: "ssh_disabled",
		},
		{
			name: "revoked grant", sshFor: sshFixture, grants: grantAlice, grant: fxGrantID,
			setup: func(t *testing.T, w world) {
				if _, err := w.store.ApplyRevocations([]policystore.Revocation{{Seq: 1, Kind: "grant", GrantID: fxGrantID}}); err != nil {
					t.Fatal(err)
				}
			}, want: "no_grant",
		},
		{
			name: "ssh reduced", sshFor: sshFixture, grants: grantAlice, grant: fxGrantID,
			setup: func(t *testing.T, w world) {
				if _, err := w.store.ApplyReductions([]policystore.Reduction{{Seq: 1, Kind: "disable_ssh", ServerTime: time.Now()}}); err != nil {
					t.Fatal(err)
				}
			}, want: "reduced:disable_ssh",
		},
		{
			name: "device bound to another key", sshFor: sshFixture, grant: fxGrantID,
			grants: func(o owner) []policy.Grant {
				return []policy.Grant{userGrant(fxGrantID, o, []string{"alice"}, otherDeviceKeyID)}
			}, want: "no_grant",
		},
		{
			name: "device bound to the requester", sshFor: sshFixture, grant: fxGrantID,
			grants: func(o owner) []policy.Grant {
				return []policy.Grant{userGrant(fxGrantID, o, []string{"alice"}, "self")}
			},
		},
		{
			// A grant that names no accounts uses the grantee's account map entries.
			name: "grant without accounts, mapped", sshFor: sshFixture, grant: fxGrantID,
			grants: func(o owner) []policy.Grant { return []policy.Grant{userGrant(fxGrantID, o, nil, "")} },
		},
		{
			// Unmapped and no directory: the same-name default fails closed.
			name: "grant without accounts, unmapped", sshFor: sshNoMap, grant: fxGrantID,
			grants: func(o owner) []policy.Grant { return []policy.Grant{userGrant(fxGrantID, o, nil, "")} },
			want:   "no_account",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, c.sshFor, c.grants)
			if c.setup != nil {
				c.setup(t, w)
			}
			gate := Gate{Policy: w.store}
			err := gate.Allow(time.Now(), w.requester(t), c.grant, "alice")
			if c.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || err.Error() != c.want {
				t.Fatalf("refusal = %v, want %q", err, c.want)
			}
		})
	}
}
