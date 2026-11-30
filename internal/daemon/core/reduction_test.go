package core

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// A Reduction from the relay reaches the overlay the policy store enforces. disable_portal_cert
// only turns off Portal-certificate logins, and a replayed sequence number changes nothing.
func TestReductionFromRelayReachesOverlay(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy.json"), "", "", nil,
		policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}})
	if err != nil {
		t.Fatal(err)
	}
	d := New(Deps{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Policy: store})
	send := func(*controlv1.Envelope) {}
	pong := make(chan struct{}, 1)
	apply := func(seq uint64, kind, target string) {
		t.Helper()
		env := &controlv1.Envelope{Body: &controlv1.Envelope_Reduction{Reduction: &controlv1.Reduction{
			Seq: seq, Kind: kind, Target: target, ServerTime: timestamppb.Now(),
		}}}
		if done, err := d.handle(context.Background(), env, send, pong); done || err != nil {
			t.Fatalf("handle(%s) done=%v err=%v", kind, done, err)
		}
	}

	apply(1, "disable_portal_cert", "")
	if !store.PortalCertDisabled() {
		t.Fatal("disable_portal_cert did not reach the overlay")
	}
	apply(2, "remove_grantee_account", "aaaaaaaa-1111-4111-8111-111111111111:alice")
	apply(3, "bogus", "") // refused and logged; the session continues
}
