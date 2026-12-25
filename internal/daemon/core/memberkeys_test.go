package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fxamacker/cbor/v2"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/metrics"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

const portalLinkUser = "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60"

type testKey struct {
	priv ed25519.PrivateKey
	pin  policy.PinnedKey
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{priv, pin}
}

func (k testKey) jwk() directory.JWK {
	return directory.JWK{KID: k.pin.ID, X: policy.EncodeBase64URL(k.pin.Public)}
}

func (k testKey) sign(t *testing.T, payload []byte) policy.Envelope {
	t.Helper()
	sig, err := policy.SignEd25519(k.pin, k.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewEnvelope(payload, sig)
}

// memberKeyWorld is a daemon whose owner's chain holds a Passkey that Portal added (PROTOCOL.md 12.36).
type memberKeyWorld struct {
	t              *testing.T
	d              *Daemon
	store          *policystore.Store
	path           string // the policy store's file
	machine        *keys.Identity
	settings       *SettingsStore
	root           testKey
	stream, member testKey
	links          []policy.Envelope // the root, then the Passkey signed by Portal
	fetches        atomic.Int32
	down           atomic.Bool // whether Portal does not answer
	listed         atomic.Bool // whether Portal lists the member key
}

func newMemberKeyWorld(t *testing.T, retry time.Duration) *memberKeyWorld {
	t.Helper()
	w := &memberKeyWorld{t: t, root: newTestKey(t), stream: newTestKey(t), member: newTestKey(t)}
	link := func(l policy.DeviceLink) []byte {
		l.Type, l.UserID, l.ChainSeq = policy.TypeDeviceLink, portalLinkUser, uint64(len(w.links))
		if len(w.links) > 0 {
			var err error
			if l.PrevHash, err = policy.LinkHeadHash(w.links[len(w.links)-1]); err != nil {
				t.Fatal(err)
			}
		}
		payload, err := jcs.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		return payload
	}
	w.links = append(w.links, w.root.sign(t, link(policy.DeviceLink{NewKey: w.root.pin.Ref("root"), NoiseKey: policy.EncodeBase64URL(make([]byte, 32)), Label: "root"})))
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := private.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:65]})
	if err != nil {
		t.Fatal(err)
	}
	passkey, err := policy.NewWebAuthnKey(cose)
	if err != nil {
		t.Fatal(err)
	}
	payload := link(policy.DeviceLink{NewKey: passkey.Ref("passkey"), Label: "passkey"})
	w.links = append(w.links, policy.NewEnvelope(payload, policy.SignPortalLink(w.member.priv, payload)))

	dir := t.TempDir()
	portalKeys := &directory.KeySet{}
	verifier := revVerifier
	verifier.MemberKey = portalKeys.MemberKey
	if w.machine, err = keys.Generate(); err != nil {
		t.Fatal(err)
	}
	w.path = filepath.Join(dir, "policy.json")
	if w.store, err = policystore.Open(w.path, "", w.machine.KeyID(), nil, verifier); err != nil {
		t.Fatal(err)
	}
	if w.settings, err = OpenSettings(filepath.Join(dir, "settings.json")); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cache := directory.NewCache(nil)
	cache.SetVerifier(verifier, log)
	w.d = New(Deps{
		Log: log, Policy: w.store, Settings: w.settings,
		Directory: cache, PortalKeys: portalKeys, KeysRetry: retry,
		FetchPortalKeys: func(context.Context) (directory.PortalKeys, error) {
			w.fetches.Add(1)
			if w.down.Load() {
				return directory.PortalKeys{}, errors.New("portal is down")
			}
			set := directory.PortalKeys{Keys: []directory.JWK{w.stream.jwk()}}
			if w.listed.Load() {
				set.MemberKeys = []directory.JWK{w.member.jwk()}
			}
			return set, nil
		},
	})
	return w
}

func (w *memberKeyWorld) signers() []policy.SignerChain {
	return []policy.SignerChain{{UserID: portalLinkUser, RootKeyID: w.root.pin.ID}}
}

func (w *memberKeyWorld) doc(version uint64, prev string) policy.MachinePolicy {
	return policy.MachinePolicy{
		Type: "hsulab.machine-policy/1", MachineID: "11111111-2222-4333-8444-555555555555", MachineKeyID: w.machine.KeyID(),
		OwnerUserID: portalLinkUser, NoiseKeyID: policy.KeyIDFor(w.machine.X25519Public()), Version: version, PrevHash: prev,
		Kind: "PERSONAL", Signers: w.signers(), AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:      policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services: []policy.Service{}, Grants: []policy.Grant{}, IssuedAt: policy.NewTimestamp(time.Now()),
	}
}

func (w *memberKeyWorld) signed(payload []byte, proof []policy.Envelope) []byte {
	w.t.Helper()
	env := w.root.sign(w.t, payload)
	env.Chains = []policy.ChainProof{{Links: proof}}
	raw, err := env.Canonical()
	if err != nil {
		w.t.Fatal(err)
	}
	return raw
}

// genesis enrolls the machine at the end of the chain in proof.
func (w *memberKeyWorld) genesis(proof []policy.Envelope) []byte {
	w.t.Helper()
	head, err := policy.LinkHeadHash(proof[len(proof)-1])
	if err != nil {
		w.t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(w.machine.Ed25519Public())
	if err != nil {
		w.t.Fatal(err)
	}
	payload, err := policy.NewApprovalPayload(w.doc(1, ""), policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: portalLinkUser, ChainSeq: uint64(len(proof)), PrevHash: head, NewKey: pin.Ref("machine"),
		NoiseKey: policy.EncodeBase64URL(w.machine.X25519Public()), Label: "machine", Kind: policy.KindMachine,
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return w.signed(payload, proof)
}

// A new machine has no relay session before its genesis, so enrollment itself fetches Portal's keys.
func TestGenesisLoadsMemberKeys(t *testing.T) {
	w := newMemberKeyWorld(t, time.Hour)
	api := &API{Daemon: w.d, Policy: w.store, Keys: w.machine, Settings: w.settings, Now: time.Now}
	req := localapi.GenesisRequest{Signers: w.signers(), Envelope: w.genesis(w.links)}
	if _, err := api.Genesis(t.Context(), req); err == nil {
		t.Fatal("a link by a key that Portal does not list was accepted")
	}
	w.listed.Store(true)
	if version, err := api.Genesis(t.Context(), req); err != nil || version != 1 {
		t.Fatal(version, err)
	}
}

// The proof of an enrolled machine ends in its approval bundle. The daemon keeps it only when it names the machine's own
// Noise key.
func TestGenesisStoresTheMachineProof(t *testing.T) {
	w := newMemberKeyWorld(t, time.Hour)
	api := &API{Daemon: w.d, Policy: w.store, Keys: w.machine, Settings: w.settings, Now: time.Now}
	approval := w.genesis(w.links[:1])
	bundle, err := policy.DecodeEnvelope(approval)
	if err != nil {
		t.Fatal(err)
	}
	proof := []policy.Envelope{w.links[0], {Payload: bundle.Payload, Signatures: bundle.Signatures}}
	if _, err := api.Genesis(t.Context(), localapi.GenesisRequest{Signers: w.signers(), Envelope: approval, MachineProof: proof}); err != nil {
		t.Fatal(err)
	}
	if got := w.settings.Get(); len(got.MachineProof) != 2 || got.OwnerUserID != portalLinkUser {
		t.Fatalf("settings %+v", got)
	}
	req, err := w.store.VerifyRequester(proof, w.machine.X25519Public())
	if err != nil || !req.Machine || req.DeviceKeyID != w.machine.KeyID() || req.UserID != portalLinkUser || req.RootKeyID != w.root.pin.ID {
		t.Fatalf("%+v %v", req, err)
	}

	other := newMemberKeyWorld(t, time.Hour)
	other.root = w.root
	api = &API{Daemon: other.d, Policy: other.store, Keys: other.machine, Settings: other.settings, Now: time.Now}
	var problem *localapi.Problem
	_, err = api.Genesis(t.Context(), localapi.GenesisRequest{Signers: w.signers(), Envelope: other.genesis(w.links[:1]), MachineProof: proof})
	if !errors.As(err, &problem) || problem.Code != "machine_proof_invalid" || len(other.settings.Get().MachineProof) != 0 {
		t.Fatal("the proof of another machine was accepted", err)
	}
}

// A Portal that never answers holds up only a chain that needs its keys, and then the reply still fits in the local API's
// write timeout (localapi.Serve, 30 seconds).
func TestGenesisWithSilentPortal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newMemberKeyWorld(t, time.Hour)
		w.d.deps.FetchPortalKeys = func(ctx context.Context) (directory.PortalKeys, error) {
			<-ctx.Done()
			return directory.PortalKeys{}, ctx.Err()
		}
		api := &API{Daemon: w.d, Policy: w.store, Keys: w.machine, Settings: w.settings, Now: time.Now}
		enroll := func(proof []policy.Envelope) (time.Duration, error) {
			started := time.Now()
			_, err := api.Genesis(t.Context(), localapi.GenesisRequest{Signers: w.signers(), Envelope: w.genesis(proof)})
			return time.Since(started), err
		}
		var problem *localapi.Problem
		if took, err := enroll(w.links); !errors.As(err, &problem) || problem.Code != localapi.CodePortalUnreachable || took > 15*time.Second {
			t.Fatal(took, err)
		}
		if took, err := enroll(w.links[:1]); err != nil || took != 0 {
			t.Fatal("a chain without a link by Portal waited for its keys", took, err)
		}
	})
}

// enroll installs version 1, whose chain needs no member key.
func (w *memberKeyWorld) enroll() {
	w.t.Helper()
	if _, err := w.store.InstallGenesis(w.signers(), w.genesis(w.links[:1]), time.Now()); err != nil {
		w.t.Fatal(err)
	}
}

// nextVersion is the policy version after prev, with the hash of its payload. Its chain needs the member key.
func (w *memberKeyWorld) nextVersion(version uint64, prev string) (*controlv1.Policy, string) {
	w.t.Helper()
	payload, err := jcs.Marshal(w.doc(version, prev))
	if err != nil {
		w.t.Fatal(err)
	}
	return &controlv1.Policy{Envelope: w.signed(payload, w.links), FeedSeq: 10 * version}, policy.HashBase64URL(payload)
}

// refused delivers a policy that must be refused with code.
func (w *memberKeyWorld) refused(p *controlv1.Policy, code string) {
	w.t.Helper()
	results := make(chan *controlv1.Envelope, 1)
	w.d.acceptPolicy(p, func(e *controlv1.Envelope) { results <- e })
	if r := nextPolicyResult(w.t, results); r.GetOk() || r.GetErrorCode() != code {
		w.t.Fatalf("want %s, got %v", code, r)
	}
}

// A policy whose chain names an unknown member key makes the daemon fetch the keys, and is then accepted. The last fetch
// was a moment ago, so the next one is postponed, not dropped.
func TestUnknownMemberKeyIsFetched(t *testing.T) {
	const retry = 500 * time.Millisecond
	w := newMemberKeyWorld(t, retry)
	w.enroll()
	sent := make(chan *controlv1.Envelope, 64)
	started := time.Now()
	w.watch(sent)
	w.listed.Store(true)
	_, head := w.store.Version()
	v2, _ := w.nextVersion(2, head)
	w.refused(v2, policy.CodeSignerNotInPreviousSet)
	if r := nextPolicyResult(t, sent); !r.GetOk() || r.GetVersion() != 2 {
		t.Fatal("not accepted with the member key", r)
	}
	if since := time.Since(started); since < retry || w.fetches.Load() != 2 {
		t.Fatalf("%d fetches in %s", w.fetches.Load(), since)
	}
}

// A fetch that failed is tried again, or a waiting policy would stay unapplied until the next hourly fetch.
func TestFailedKeyFetchIsTriedAgain(t *testing.T) {
	w := newMemberKeyWorld(t, 10*time.Millisecond)
	w.enroll()
	w.listed.Store(true)
	w.down.Store(true)
	sent := make(chan *controlv1.Envelope, 64)
	w.watch(sent)
	_, head := w.store.Version()
	v2, _ := w.nextVersion(2, head)
	w.refused(v2, policy.CodeSignerNotInPreviousSet)
	deadline := time.Now().Add(5 * time.Second)
	for n := w.fetches.Load(); w.fetches.Load() < n+2; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the failed fetch was not tried again")
		}
	}
	w.down.Store(false)
	if r := nextPolicyResult(t, sent); !r.GetOk() || r.GetVersion() != 2 {
		t.Fatal("not accepted after Portal came back", r)
	}
}

// The versions after a waiting one wait too: the relay sends each once in a session, so a dropped one would stay unapplied.
func TestLaterVersionsWaitInOrder(t *testing.T) {
	w := newMemberKeyWorld(t, time.Hour)
	w.enroll()
	if _, err := w.store.ApplyReductions([]policystore.Reduction{{Seq: 25, Kind: "disable_ssh"}, {Seq: 35, Kind: "disable_portal_cert"}}); err != nil {
		t.Fatal(err)
	}
	_, head := w.store.Version()
	v2, head2 := w.nextVersion(2, head)
	v3, head3 := w.nextVersion(3, head2)
	w.refused(v3, policy.CodePolicyVersionGap)
	if len(w.d.waitingPolicies) != 0 {
		t.Fatal("a gap that no waiting version explains is kept")
	}
	w.refused(v2, policy.CodeSignerNotInPreviousSet)
	w.refused(v3, policy.CodePolicyVersionGap)
	w.refused(v3, policy.CodePolicyVersionGap) // A new session delivers it again.

	sent := make(chan *controlv1.Envelope, 64)
	send := func(e *controlv1.Envelope) { sent <- e }
	if !w.d.refreshPortalKeys(t.Context(), send) {
		t.Fatal("keys not fetched")
	}
	if version, _ := w.store.Version(); version != 1 {
		t.Fatal("accepted without the member key", version)
	}
	w.listed.Store(true)
	sent = make(chan *controlv1.Envelope, 64)
	if !w.d.refreshPortalKeys(t.Context(), send) {
		t.Fatal("keys not fetched")
	}
	if version, got := w.store.Version(); version != 3 || got != head3 {
		t.Fatal("the later version was lost", version)
	}
	if len(sent) != 2 {
		t.Fatalf("%d results, want one for each version", len(sent))
	}
	// Each accepted version lifts the reductions that Connect cleared before it (feed seq 20 and 30).
	if w.store.Reduced("disable_ssh", "") || !w.store.Reduced("disable_portal_cert", "") {
		t.Fatal("the reductions do not match the accepted version")
	}
}

// A new session applies the waiting versions itself, also when the relay sends none.
func TestWaitingVersionsOutliveTheSession(t *testing.T) {
	w := newMemberKeyWorld(t, time.Hour)
	w.enroll()
	w.d.deps.Sampler = metrics.NewSampler()
	_, head := w.store.Version()
	v2, head2 := w.nextVersion(2, head)
	v3, _ := w.nextVersion(3, head2)
	w.refused(v2, policy.CodeSignerNotInPreviousSet)
	w.refused(v3, policy.CodePolicyVersionGap)
	w.listed.Store(true)

	daemonEnd, relay := net.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_ = w.d.serve(ctx, &fakeSession{daemonEnd: daemonEnd, done: make(chan struct{})})
	}()
	defer func() { cancel(); _ = relay.Close(); <-ended }()
	_ = relay.SetDeadline(time.Now().Add(5 * time.Second))
	if e, err := ReadFrame(relay); err != nil || e.GetHello() == nil {
		t.Fatal("no Hello", err)
	}
	if err := WriteFrame(relay, &controlv1.Envelope{Body: &controlv1.Envelope_Welcome{Welcome: &controlv1.Welcome{ProtoVersion: 1, RelayTime: timestamppb.Now()}}}); err != nil {
		t.Fatal(err)
	}
	for {
		e, err := ReadFrame(relay)
		if err != nil {
			t.Fatal("the waiting versions were not applied", err)
		}
		if r := e.GetPolicyResult(); r.GetOk() && r.GetVersion() == 3 {
			return
		}
	}
}

// A relay cannot make the daemon keep any number of versions.
func TestWaitingPoliciesAreBounded(t *testing.T) {
	w := newMemberKeyWorld(t, time.Hour)
	w.enroll()
	_, head := w.store.Version()
	v2, prev := w.nextVersion(2, head)
	w.refused(v2, policy.CodeSignerNotInPreviousSet)
	for version := uint64(3); version < maxWaitingPolicies+10; version++ {
		var next *controlv1.Policy
		next, prev = w.nextVersion(version, prev)
		w.refused(next, policy.CodePolicyVersionGap)
	}
	if n := len(w.d.waitingPolicies); n != maxWaitingPolicies {
		t.Fatalf("%d versions are kept", n)
	}
}

// A chain that keeps naming an unknown key does not make the daemon ask Portal again and again.
func TestUnknownMemberKeyDoesNotHammerPortal(t *testing.T) {
	w := newMemberKeyWorld(t, time.Hour)
	w.watch(make(chan *controlv1.Envelope, 64))
	for range 50 {
		w.d.deps.PortalKeys.MemberKey(w.member.pin.ID)
		time.Sleep(time.Millisecond)
	}
	if n := w.fetches.Load(); n != 1 {
		t.Fatalf("%d fetches, want only the first one", n)
	}
}

// watch runs directoryWatch until the test ends and waits for its first fetch.
func (w *memberKeyWorld) watch(sent chan *controlv1.Envelope) {
	w.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.d.directoryWatch(ctx, func(e *controlv1.Envelope) { sent <- e })
	}()
	w.t.Cleanup(func() { cancel(); <-done })
	select {
	case <-sent: // The directory request follows the first fetch.
	case <-time.After(5 * time.Second):
		w.t.Fatal("no directory request")
	}
}

func nextPolicyResult(t *testing.T, sent chan *controlv1.Envelope) *controlv1.PolicyResult {
	t.Helper()
	for {
		select {
		case e := <-sent:
			if r := e.GetPolicyResult(); r != nil {
				return r
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no policy result")
		}
	}
}
