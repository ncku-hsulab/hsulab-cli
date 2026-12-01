package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/commands"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/metrics"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// The daemon asks for the directory proof after Welcome, trusts the Portal key set it receives, and
// then answers role and admin questions from the verified snapshot.
func TestDirectoryProofFromRelayFeedsMembership(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy.json"), "", "", nil, policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := OpenSettings(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := settings.Update(func(s *Settings) { s.MachineID = "11111111-2222-4333-8444-555555555555" }); err != nil {
		t.Fatal(err)
	}
	portalPub, portalPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid := policy.KeyIDFor(portalPub)
	body, err := json.Marshal(directory.Snapshot{
		Format: 1, Generation: 1, KeyID: kid,
		Users: []directory.User{{ID: "u-admin", Status: "ACTIVE", Admin: true, Roles: []string{"r-lab"}}, {ID: "u-role", Status: "ACTIVE", Roles: []string{"r-admin"}}},
		Roles: []directory.Role{{ID: "r-admin", Name: "admin"}, {ID: "r-lab", Name: "lab"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(map[string]any{"keys": []directory.JWK{{KID: kid, X: policy.EncodeBase64URL(portalPub)}}})
	if err != nil {
		t.Fatal(err)
	}

	cache := directory.NewCache(nil)
	portalKeys := &directory.KeySet{}
	dialer := &fakeDialer{sessions: make(chan *fakeSession, 4)}
	d := New(Deps{
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Identity:     id,
		Settings:     settings,
		Version:      "test",
		Dialer:       dialer,
		Policy:       store,
		Commands:     &commands.Dispatcher{},
		Sampler:      metrics.NewSampler(),
		Now:          time.Now,
		Backoff:      func(int) time.Duration { return 10 * time.Millisecond },
		PingInterval: time.Hour,
		Directory:    cache,
		PortalKeys:   portalKeys,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = d.Run(ctx) }()

	relay := <-relayConns
	defer func() { _ = relay.Close() }()
	send := func(env *controlv1.Envelope) {
		t.Helper()
		if err := WriteFrame(relay, env); err != nil {
			t.Fatal(err)
		}
	}
	recvUntil := func(match func(*controlv1.Envelope) bool) *controlv1.Envelope {
		t.Helper()
		for {
			_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
			env, err := ReadFrame(relay)
			if err != nil {
				t.Fatalf("read frame: %v", err)
			}
			if match(env) {
				return env
			}
		}
	}
	recvUntil(func(e *controlv1.Envelope) bool { return e.GetHello() != nil })
	send(&controlv1.Envelope{Body: &controlv1.Envelope_Welcome{Welcome: &controlv1.Welcome{ProtoVersion: 1, RelayTime: timestamppb.Now()}}})
	recvUntil(func(e *controlv1.Envelope) bool { return e.GetDirectoryProofRequest() != nil })

	send(&controlv1.Envelope{Body: &controlv1.Envelope_PortalKeys{PortalKeys: &controlv1.PortalKeys{Jwks: jwks}}})
	signature := ed25519.Sign(portalPriv, body)
	send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProof{DirectoryProof: &controlv1.DirectoryProof{
		Body: body, Signature: signature, Kid: kid,
	}}})

	deadline := time.Now().Add(5 * time.Second)
	for !cache.Fresh() {
		if time.Now().After(deadline) {
			t.Fatal("directory snapshot never accepted")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, admin, ok := cache.Member("u-admin"); !ok || !admin {
		t.Fatalf("admin indicator not honored (ok=%v admin=%v)", ok, admin)
	}
	if _, admin, ok := cache.Member("u-role"); !ok || admin {
		t.Fatalf("role named admin granted administrator status (ok=%v admin=%v)", ok, admin)
	}
}

// TestProofBeforeKeysIsDeferredWithoutAnUntrustedWarning: a new machine's first directory proof can arrive before the
// Portal key set. The daemon waits for the keys and reports nothing untrusted meanwhile (the relay would log a re-pin
// warning ten seconds after every enrollment otherwise). The proof is accepted once the keys arrive.
func TestProofBeforeKeysIsDeferredWithoutAnUntrustedWarning(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy.json"), "", "", nil, policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := OpenSettings(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := settings.Update(func(s *Settings) { s.MachineID = "11111111-2222-4333-8444-555555555555" }); err != nil {
		t.Fatal(err)
	}
	portalPub, portalPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid := policy.KeyIDFor(portalPub)
	body, err := json.Marshal(directory.Snapshot{Format: 1, Generation: 1, KeyID: kid})
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(map[string]any{"keys": []directory.JWK{{KID: kid, X: policy.EncodeBase64URL(portalPub)}}})
	if err != nil {
		t.Fatal(err)
	}
	cache := directory.NewCache(nil)
	portalKeys := &directory.KeySet{}
	dialer := &fakeDialer{sessions: make(chan *fakeSession, 4)}
	d := New(Deps{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Identity: id, Settings: settings, Version: "test", Dialer: dialer,
		Policy: store, Commands: &commands.Dispatcher{}, Sampler: metrics.NewSampler(), Now: time.Now,
		Backoff: func(int) time.Duration { return 10 * time.Millisecond }, PingInterval: time.Hour,
		Directory: cache, PortalKeys: portalKeys,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = d.Run(ctx) }()

	relay := <-relayConns
	defer func() { _ = relay.Close() }()
	send := func(env *controlv1.Envelope) {
		t.Helper()
		if err := WriteFrame(relay, env); err != nil {
			t.Fatal(err)
		}
	}
	recvUntil := func(match func(*controlv1.Envelope) bool) *controlv1.Envelope {
		t.Helper()
		for {
			_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
			env, err := ReadFrame(relay)
			if err != nil {
				t.Fatalf("read frame: %v", err)
			}
			if match(env) {
				return env
			}
		}
	}
	recvUntil(func(e *controlv1.Envelope) bool { return e.GetHello() != nil })
	send(&controlv1.Envelope{Body: &controlv1.Envelope_Welcome{Welcome: &controlv1.Welcome{ProtoVersion: 1, RelayTime: timestamppb.Now()}}})
	recvUntil(func(e *controlv1.Envelope) bool { return e.GetDirectoryProofRequest() != nil })

	// The proof first, with no key set yet.
	send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProof{DirectoryProof: &controlv1.DirectoryProof{
		Body: body, Signature: ed25519.Sign(portalPriv, body), Kid: kid,
	}}})
	// Nothing untrusted may be reported while the keys are missing.
	quiet := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(quiet) {
		_ = relay.SetReadDeadline(quiet)
		env, err := ReadFrame(relay)
		if err != nil {
			break
		}
		if st := env.GetDirectoryStatus(); st != nil && !st.Trusted {
			t.Fatalf("an untrusted-key status was reported before any key set arrived: kid %q", st.Kid)
		}
	}

	// Then the key set: the deferred proof is evaluated and accepted.
	send(&controlv1.Envelope{Body: &controlv1.Envelope_PortalKeys{PortalKeys: &controlv1.PortalKeys{Jwks: jwks}}})
	deadline := time.Now().Add(5 * time.Second)
	for !cache.Fresh() {
		if time.Now().After(deadline) {
			t.Fatal("the deferred proof was never accepted after the keys arrived")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
