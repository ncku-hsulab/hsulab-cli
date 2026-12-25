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

// After a Welcome the relay replays the reductions in force and ends its catch-up with ReplayComplete (PROTOCOL.md
// 12.25): the overlay becomes exactly that set, so a reduction Connect cleared while the daemon was away is lifted
// (12.20). MachineSettings, also replayed, decides nothing about reductions.
func TestReplayCompleteReplacesReductionOverlay(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy.json"), "", "", nil,
		policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := OpenSettings(filepath.Join(t.TempDir(), "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	d := New(Deps{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Policy: store, Settings: settings})
	send := func(*controlv1.Envelope) {}
	pong := make(chan struct{}, 1)
	handle := func(env *controlv1.Envelope) {
		t.Helper()
		if done, err := d.handle(context.Background(), env, send, pong); done || err != nil {
			t.Fatalf("handle: done=%v err=%v", done, err)
		}
	}
	reduction := func(seq uint64, kind string) *controlv1.Envelope {
		return &controlv1.Envelope{Body: &controlv1.Envelope_Reduction{Reduction: &controlv1.Reduction{Seq: seq, Kind: kind, ServerTime: timestamppb.Now()}}}
	}
	settingsMsg := &controlv1.Envelope{Body: &controlv1.Envelope_MachineSettings{MachineSettings: &controlv1.MachineSettings{AutoUpdate: true}}}
	complete := func(seq uint64) *controlv1.Envelope {
		return &controlv1.Envelope{Body: &controlv1.Envelope_ReplayComplete{ReplayComplete: &controlv1.ReplayComplete{FeedSeq: seq}}}
	}

	handle(reduction(1, "disable_portal_cert"))
	if !store.PortalCertDisabled() {
		t.Fatal("live reduction not applied")
	}
	// Reconnect: the relay still holds the reduction (under its own seq) and replays it. MachineSettings comes before
	// the end of the replay and changes nothing.
	d.catchingUp, d.caughtReductions = true, nil
	handle(settingsMsg)
	handle(reduction(2, "disable_portal_cert"))
	handle(complete(2))
	if !store.PortalCertDisabled() {
		t.Fatal("a replayed reduction in force was lifted")
	}
	// The same item again, live after the replay, changes nothing (idempotent by seq), and neither does a stray
	// ReplayComplete or MachineSettings.
	handle(reduction(2, "disable_portal_cert"))
	handle(complete(2))
	handle(settingsMsg)
	if !store.PortalCertDisabled() {
		t.Fatal("a repeated frame changed the overlay")
	}
	// Reconnect after Connect cleared it: MachineSettings alone lifts nothing; ReplayComplete with nothing replayed does.
	d.catchingUp, d.caughtReductions = true, nil
	handle(settingsMsg)
	if !store.PortalCertDisabled() {
		t.Fatal("MachineSettings ended the replay")
	}
	handle(complete(3))
	if store.PortalCertDisabled() {
		t.Fatal("a reduction the relay no longer holds is still in force")
	}
}

// A policy version accepted during the replay clears the replayed reductions before its feed_seq, which Connect
// cleared when it accepted the version, and keeps the ones after it (PROTOCOL.md 12.26). The same applies live.
func TestPolicyFeedSeqClearsSupersededReductions(t *testing.T) {
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy.json"), "", "", nil,
		policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}})
	if err != nil {
		t.Fatal(err)
	}
	d := New(Deps{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Policy: store})
	send := func(*controlv1.Envelope) {}
	pong := make(chan struct{}, 1)
	handle := func(env *controlv1.Envelope) {
		t.Helper()
		if done, err := d.handle(context.Background(), env, send, pong); done || err != nil {
			t.Fatalf("handle: done=%v err=%v", done, err)
		}
	}
	reduction := func(seq uint64, kind string) *controlv1.Envelope {
		return &controlv1.Envelope{Body: &controlv1.Envelope_Reduction{Reduction: &controlv1.Reduction{Seq: seq, Kind: kind, ServerTime: timestamppb.Now()}}}
	}
	complete := &controlv1.Envelope{Body: &controlv1.Envelope_ReplayComplete{ReplayComplete: &controlv1.ReplayComplete{FeedSeq: 20}}}

	// Replay: two reductions, then a live version accepted at feed seq 10 arrives before ReplayComplete.
	d.catchingUp, d.caughtReductions = true, nil
	handle(reduction(5, "disable_portal_cert"))
	handle(reduction(12, "disable_ssh"))
	if err := store.ClearReductionsBefore(10); err != nil {
		t.Fatal(err)
	}
	handle(complete)
	if store.PortalCertDisabled() {
		t.Fatal("a reduction the version superseded survived the replay")
	}
	if !store.Reduced("disable_ssh", "") {
		t.Fatal("a reduction accepted after the version was lifted")
	}
	// Live: a version at feed seq 30 lifts seq 12, and a stale replay of seq 12 cannot bring it back.
	if err := store.ClearReductionsBefore(30); err != nil {
		t.Fatal(err)
	}
	if store.Reduced("disable_ssh", "") {
		t.Fatal("a live version kept a superseded reduction")
	}
	d.catchingUp, d.caughtReductions = true, nil
	handle(reduction(12, "disable_ssh"))
	handle(complete)
	if store.Reduced("disable_ssh", "") {
		t.Fatal("a replay restored a superseded reduction")
	}
}
