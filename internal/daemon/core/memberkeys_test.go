package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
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

// memberKeyWorld is a daemon whose owner's chain holds a Passkey that Portal added (PROTOCOL.md 12.35).
type memberKeyWorld struct {
	t              *testing.T
	d              *Daemon
	store          *policystore.Store
	machine        *keys.Identity
	settings       *SettingsStore
	root           testKey
	stream, member testKey
	links          []policy.Envelope // the root, then the Passkey signed by Portal
	fetches        atomic.Int32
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
	if w.store, err = policystore.Open(filepath.Join(dir, "policy.json"), "", w.machine.KeyID(), nil, verifier); err != nil {
		t.Fatal(err)
	}
	if w.settings, err = OpenSettings(filepath.Join(dir, "settings.json")); err != nil {
		t.Fatal(err)
	}
	w.d = New(Deps{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Policy: w.store, Settings: w.settings,
		Directory: directory.NewCache(nil), PortalKeys: portalKeys, KeysRetry: retry,
		FetchPortalKeys: func(context.Context) (directory.PortalKeys, error) {
			w.fetches.Add(1)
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

// A policy whose chain names an unknown member key makes the daemon fetch the keys, and is then accepted.
func TestUnknownMemberKeyIsFetched(t *testing.T) {
	w := newMemberKeyWorld(t, time.Nanosecond)
	if _, err := w.store.InstallGenesis(w.signers(), w.genesis(w.links[:1]), time.Now()); err != nil {
		t.Fatal(err)
	}
	sent := make(chan *controlv1.Envelope, 64)
	w.watch(sent)
	w.listed.Store(true)
	_, head := w.store.Version()
	payload, err := jcs.Marshal(w.doc(2, head))
	if err != nil {
		t.Fatal(err)
	}
	w.d.acceptPolicy(&controlv1.Policy{Envelope: w.signed(payload, w.links)}, func(e *controlv1.Envelope) { sent <- e })
	if r := nextPolicyResult(t, sent); r.GetOk() || r.GetErrorCode() != policy.CodeSignerNotInPreviousSet {
		t.Fatal("accepted without the member key", r)
	}
	if r := nextPolicyResult(t, sent); !r.GetOk() || r.GetVersion() != 2 {
		t.Fatal("not accepted with the member key", r)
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
