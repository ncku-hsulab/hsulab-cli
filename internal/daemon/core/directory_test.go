package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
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
		Format: 1, Generation: 1, KeyID: kid, IssuedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Users: []directory.User{
			{ID: "u-admin", Status: "ACTIVE", Admin: true, Roles: []string{"r-lab"}, PasskeyKeyIDs: []string{"sha256:admin-root"}},
			{ID: "u-role", Status: "ACTIVE", Roles: []string{"r-admin"}, PasskeyKeyIDs: []string{"sha256:role-root"}},
		},
		Roles:      []directory.Role{{ID: "r-admin", Name: "admin"}, {ID: "r-lab", Name: "lab"}},
		ChainRoots: []directory.ChainRoot{{UserID: "u-admin", RootKeyID: "sha256:admin-root"}, {UserID: "u-role", RootKeyID: "sha256:role-root"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cache := directory.NewCache(nil)
	portalKeys := &directory.KeySet{}
	dialer := &fakeDialer{sessions: make(chan *fakeSession, 4)}
	d := New(Deps{
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		Identity:        id,
		Settings:        settings,
		Version:         "test",
		Dialer:          dialer,
		Policy:          store,
		Commands:        &commands.Dispatcher{},
		Sampler:         metrics.NewSampler(),
		Now:             time.Now,
		Backoff:         func(int) time.Duration { return 10 * time.Millisecond },
		PingInterval:    time.Hour,
		Directory:       cache,
		PortalKeys:      portalKeys,
		FetchPortalKeys: originKeys(directory.JWK{KID: kid, X: policy.EncodeBase64URL(portalPub)}),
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
	if _, ok := cache.Member("u-admin"); !ok || !cache.IsAdmin("u-admin", "sha256:admin-root") {
		t.Fatalf("admin indicator not honored (member=%v)", ok)
	}
	if _, ok := cache.Member("u-role"); !ok || cache.IsAdmin("u-role", "sha256:role-root") {
		t.Fatalf("role named admin granted administrator status (member=%v)", ok)
	}
}

// originKeys returns a FetchPortalKeys that answers with keys (the Portal origin in production).
func originKeys(keys ...directory.JWK) func(context.Context) ([]directory.JWK, error) {
	return func(context.Context) ([]directory.JWK, error) { return keys, nil }
}

// TestProofBeforeKeysIsDeferredWithoutAnUntrustedWarning: a proof can arrive before the Portal keys are fetched. The
// daemon waits for them and reports nothing untrusted meanwhile (the relay would log a re-pin warning otherwise). The
// proof is accepted once the origin answers (PROTOCOL.md 12.1c, H2).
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
	body, err := json.Marshal(directory.Snapshot{Format: 1, Generation: 1, KeyID: kid, IssuedAt: time.Now().UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	// The origin is unreachable for the first fetch and answers from the second on.
	var fetches atomic.Int32
	fetch := func(ctx context.Context) ([]directory.JWK, error) {
		if fetches.Add(1) == 1 {
			return nil, errors.New("origin unreachable")
		}
		return originKeys(directory.JWK{KID: kid, X: policy.EncodeBase64URL(portalPub)})(ctx)
	}
	cache := directory.NewCache(nil)
	portalKeys := &directory.KeySet{}
	dialer := &fakeDialer{sessions: make(chan *fakeSession, 4)}
	d := New(Deps{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Identity: id, Settings: settings, Version: "test", Dialer: dialer,
		Policy: store, Commands: &commands.Dispatcher{}, Sampler: metrics.NewSampler(), Now: time.Now,
		Backoff: func(int) time.Duration { return 10 * time.Millisecond }, PingInterval: time.Hour,
		Directory: cache, PortalKeys: portalKeys, FetchPortalKeys: fetch, KeysRetry: 10 * time.Millisecond,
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

	// The proof first, while the origin has not answered.
	send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProof{DirectoryProof: &controlv1.DirectoryProof{
		Body: body, Signature: ed25519.Sign(portalPriv, body), Kid: kid,
	}}})
	// Nothing untrusted may be reported while no key is known.
	quiet := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(quiet) {
		_ = relay.SetReadDeadline(quiet)
		env, err := ReadFrame(relay)
		if err != nil {
			break
		}
		if st := env.GetDirectoryStatus(); st != nil && !st.Trusted {
			t.Fatalf("an untrusted-key status was reported before any key was known: kid %q", st.Kid)
		}
	}
	// The next proof request (the daemon asks again every 30 s while it has no fresh snapshot) finds the origin
	// answering; the deferred proof is then evaluated and accepted.
	send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProof{DirectoryProof: &controlv1.DirectoryProof{
		Body: body, Signature: ed25519.Sign(portalPriv, body), Kid: kid,
	}}})
	deadline := time.Now().Add(5 * time.Second)
	for !cache.Fresh() {
		if time.Now().After(deadline) {
			t.Fatal("the deferred proof was never accepted after the origin answered")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRelayKeySetIsIgnored: a Portal key set sent by the relay is never trusted (PROTOCOL.md 12.1c, H2). A snapshot
// signed by a key only the relay names is refused, and no snapshot is accepted.
func TestRelayKeySetIsIgnored(t *testing.T) {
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
	realPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	roguePub, roguePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rogueKID := policy.KeyIDFor(roguePub)
	body, err := json.Marshal(directory.Snapshot{Format: 1, Generation: 1, KeyID: rogueKID, IssuedAt: time.Now().UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	relayJWKS, err := json.Marshal(map[string]any{"keys": []directory.JWK{{KID: rogueKID, X: policy.EncodeBase64URL(roguePub)}}})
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
		FetchPortalKeys: originKeys(directory.JWK{KID: policy.KeyIDFor(realPub), X: policy.EncodeBase64URL(realPub)}),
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
	send(&controlv1.Envelope{Body: &controlv1.Envelope_PortalKeys{PortalKeys: &controlv1.PortalKeys{Jwks: relayJWKS}}})
	send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProof{DirectoryProof: &controlv1.DirectoryProof{
		Body: body, Signature: ed25519.Sign(roguePriv, body), Kid: rogueKID,
	}}})
	time.Sleep(300 * time.Millisecond)
	if cache.Fresh() {
		t.Fatal("a snapshot signed by a key only the relay named was accepted")
	}
	if len(portalKeys.Trusted()) == 0 {
		t.Fatal("the origin key set was not accepted")
	}
	for _, kid := range portalKeys.Trusted() {
		if kid == rogueKID {
			t.Fatal("the relay's key became trusted")
		}
	}
}
