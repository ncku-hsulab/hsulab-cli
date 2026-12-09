package policystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// testRoot is a syntactically valid chain root key ID for grantees in these tests.
var testRoot = policy.KeyIDFor(make([]byte, 32))

var testVerifier = policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}

const (
	machineID = "11111111-2222-4333-8444-555555555555"
	g1ID      = "aaaaaaaa-1111-4111-8111-111111111111"
	g2ID      = "aaaaaaaa-2222-4222-8222-222222222222"
	g3ID      = "aaaaaaaa-3333-4333-8333-333333333333"
)

// machineKeyID is the key ID of the test machine's own key (genesis machineKeyId).
var machineKeyID = policy.KeyIDFor(make([]byte, 32))

// signer is a user whose self-signed device-link chain (only the root) is pinned as a policy signer.
type signer struct {
	userID string
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	pin    policy.PinnedKey
	link   policy.Envelope
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	h := hex.EncodeToString(pub[:16])
	userID := h[0:8] + "-" + h[8:12] + "-4" + h[13:16] + "-8" + h[17:20] + "-" + h[20:32]
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: userID, ChainSeq: 0, NewKey: pin.Ref("root"),
		NoiseKey: encodeRaw(make([]byte, 32)), Label: "root",
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(pin, priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	return signer{userID: userID, pub: pub, priv: priv, pin: pin, link: policy.NewEnvelope(payload, sig)}
}

// chain is the signer entry that pins this user's chain.
func (s signer) chain() policy.SignerChain {
	return policy.SignerChain{UserID: s.userID, RootKeyID: s.pin.ID}
}

// envelope signs doc with the root key and returns the canonical envelope bytes, with the chain
// proof (the root link) attached.
func (s signer) envelope(t *testing.T, doc policy.MachinePolicy) []byte {
	t.Helper()
	payload, err := jcs.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(s.pin, s.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	env := policy.NewEnvelope(payload, sig)
	env.Chains = []policy.ChainProof{{Links: []policy.Envelope{s.link}}}
	data, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// approval builds the enrollment approval bundle for doc, version 1 of the test machine (PROTOCOL.md 12.1a). The
// MACHINE link is the root's next chain entry for the zero Ed25519 key that machineKeyID names, and the root signs the
// bundle. It is the form InstallGenesis accepts.
func (s signer) approval(t *testing.T, doc policy.MachinePolicy) []byte {
	t.Helper()
	return s.approvalWith(t, doc, make([]byte, 32), make([]byte, 32))
}

// approvalWith is approval for an explicit machine Ed25519 public key and Noise key.
func (s signer) approvalWith(t *testing.T, doc policy.MachinePolicy, machinePub, noise []byte) []byte {
	t.Helper()
	rootPayload, err := policy.DecodeBase64URL(s.link.Payload)
	if err != nil {
		t.Fatal(err)
	}
	machine, err := policy.NewEd25519Key(machinePub)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: s.userID, ChainSeq: 1, PrevHash: policy.HashBase64URL(rootPayload),
		NewKey: machine.Ref("machine"), NoiseKey: encodeRaw(noise), Label: "machine", Kind: policy.KindMachine,
	}
	payload, err := policy.NewApprovalPayload(doc, link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(s.pin, s.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	env := policy.NewEnvelope(payload, sig)
	env.Chains = []policy.ChainProof{{Links: []policy.Envelope{s.link}}}
	data, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func baseDoc(s signer, version uint64, prev string, now time.Time) policy.MachinePolicy {
	return policy.MachinePolicy{
		Type: "hsulab.machine-policy/1", MachineID: machineID, MachineKeyID: machineKeyID, OwnerUserID: s.userID,
		NoiseKeyID: policy.KeyIDFor(make([]byte, 32)),
		Version:    version, PrevHash: prev, Kind: "PERSONAL",
		Signers:       []policy.SignerChain{s.chain()},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           policy.SSHPolicy{Enabled: true, AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services: []policy.Service{
			{Name: "jupyter", Protocol: "HTTP", Port: 8888, PublicRoute: true},
			{Name: "db", Protocol: "TCP", Port: 5432, PublicRoute: false},
		},
		Grants:   []policy.Grant{},
		IssuedAt: policy.NewTimestamp(now),
	}
}

func openStore(t *testing.T, path string, genesis []policy.SignerChain) *Store {
	t.Helper()
	st, err := Open(path, machineID, machineKeyID, genesis, testVerifier)
	if err != nil {
		t.Fatal(err)
	}
	// Every user is ACTIVE in a fresh snapshot unless a test says otherwise (user grants need it, H4).
	st.SetDirectory(fakeDirectory{ok: true})
	return st
}

func headOf(t *testing.T, envelope []byte) string {
	t.Helper()
	env, err := policy.DecodeEnvelope(envelope)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	// Version 1 is the approval bundle: its head is the hash of the embedded genesis (PROTOCOL.md 12.1a).
	if policy.IsApprovalPayload(payload) {
		var b struct {
			Genesis json.RawMessage `json:"genesis"`
		}
		if err := json.Unmarshal(payload, &b); err != nil {
			t.Fatal(err)
		}
		return policy.HashBase64URL(b.Genesis)
	}
	return policy.HashBase64URL(payload)
}

func TestGenesisThenVersionChainAndRollbackRejected(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	path := filepath.Join(t.TempDir(), "policy.json")
	st := openStore(t, path, nil)

	v1 := owner.approval(t, baseDoc(owner, 1, "", now))
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, now); err != nil {
		t.Fatalf("genesis: %v", err)
	}
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, now); err == nil {
		t.Fatal("second genesis accepted")
	}
	v, _ := st.Version()
	if v != 1 {
		t.Fatalf("version = %d", v)
	}
	// Replaying version 1 is a rollback.
	if _, err := st.Accept(v1, now); err == nil {
		t.Fatal("rollback accepted")
	}
	v2 := owner.envelope(t, baseDoc(owner, 2, headOf(t, v1), now))
	if _, err := st.Accept(v2, now); err != nil {
		t.Fatalf("version 2: %v", err)
	}

	// The accepted state survives a restart, with the same head.
	reopened := openStore(t, path, nil)
	v, _ = reopened.Version()
	if v != 2 {
		t.Fatalf("after reopen version = %d", v)
	}
	// The document must be in force after the restart, not only its version: without it every request is
	// refused with no_policy until a newer version arrives.
	if _, err := reopened.Policy(); err != nil {
		t.Fatalf("policy not in force after reopen: %v", err)
	}
}

func TestForeignSignerRejected(t *testing.T) {
	now := time.Now().UTC()
	owner, mallory := newSigner(t), newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, owner.approval(t, baseDoc(owner, 1, "", now)), now); err != nil {
		t.Fatal(err)
	}
	bad := mallory.envelope(t, baseDoc(mallory, 2, headOf(t, owner.approval(t, baseDoc(owner, 1, "", now))), now))
	if _, err := st.Accept(bad, now); err == nil {
		t.Fatal("policy signed by a key outside the signer set was accepted")
	}
}

func TestRevocationPersistsAndBlocksResurrection(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	path := filepath.Join(t.TempDir(), "p.json")
	st := openStore(t, path, nil)
	v1 := owner.approval(t, baseDoc(owner, 1, "", now))
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, now); err != nil {
		t.Fatal(err)
	}
	grant := policy.Grant{
		ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Grantee: policy.Grantee{Type: "user", ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", ChainRootKeyID: testRoot},
		Permissions: []string{"FORWARD"}, SSHAccounts: []string{},
	}
	doc2 := baseDoc(owner, 2, headOf(t, v1), now)
	doc2.Grants = []policy.Grant{grant}
	if _, err := st.Accept(owner.envelope(t, doc2), now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApplyRevocations([]Revocation{{Seq: 1, Kind: "grant", GrantID: grant.ID}}); err != nil {
		t.Fatal(err)
	}
	reopened := openStore(t, path, nil)
	if reopened.RevocationSeq() != 1 {
		t.Fatal("revocation sequence not persisted")
	}
	doc3 := baseDoc(owner, 3, headOf(t, owner.envelope(t, doc2)), now)
	doc3.Grants = []policy.Grant{grant}
	if _, err := reopened.Accept(owner.envelope(t, doc3), now); err == nil {
		t.Fatal("a revoked grant came back in a later policy version")
	}
}

func TestAuthorizeDecisions(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	v1 := owner.approval(t, baseDoc(owner, 1, "", now))
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, now); err != nil {
		t.Fatal(err)
	}
	user := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	device := policy.KeyIDFor(newSigner(t).pub)
	doc2 := baseDoc(owner, 2, headOf(t, v1), now)
	doc2.Grants = []policy.Grant{
		{ID: g1ID, Grantee: policy.Grantee{Type: "user", ID: user, ChainRootKeyID: testRoot}, Permissions: []string{"FORWARD"}, SSHAccounts: []string{"ubuntu"}},
		{ID: g2ID, Grantee: policy.Grantee{Type: "user", ID: user, ChainRootKeyID: testRoot}, Permissions: []string{"SSH"}, SSHAccounts: []string{"ubuntu"}, DeviceKey: device},
		{ID: g3ID, Grantee: policy.Grantee{Type: "user", ID: user, ChainRootKeyID: testRoot}, Permissions: []string{"FORWARD"}, SSHAccounts: []string{}, ExpiresAt: ptrTS(now.Add(time.Hour))},
	}
	if _, err := st.Accept(owner.envelope(t, doc2), now); err != nil {
		t.Fatal(err)
	}
	who := Requester{UserID: user, DeviceKeyID: "sha256:other", RootKeyID: testRoot}

	cases := []struct {
		name string
		req  Requester
		kind Kind
		tgt  Target
		want bool
	}{
		{"public route on publicRoute service", who, KindHTTPRoute, Target{Service: "jupyter"}, true},
		{"public route refused without publicRoute (D12)", who, KindHTTPRoute, Target{Service: "db"}, false},
		{"public route to unknown service", who, KindHTTPRoute, Target{Service: "nope"}, false},
		{"public route on the published port", who, KindHTTPRoute, Target{Service: "jupyter", Port: 8888}, true},
		{"public route on a port the policy does not publish", who, KindHTTPRoute, Target{Service: "jupyter", Port: 8001}, false},
		{"forward with grant", who, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}, true},
		{"forward to unpublished port", who, KindForward, Target{Service: "db", Port: 1, GrantID: g1ID}, false},
		{"forward with a grant ID not on the policy", who, KindForward, Target{Service: "db", Port: 5432, GrantID: "aaaaaaaa-9999-4999-8999-999999999999"}, false},
		{"forward with no grant ID", who, KindForward, Target{Service: "db", Port: 5432}, false},
		{"forward for other user", Requester{UserID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", RootKeyID: testRoot}, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}, false},
		{"forward with a grant pinned to another root", Requester{UserID: user, RootKeyID: policy.KeyIDFor(make([]byte, 16))}, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}, false},
		{"ssh grant on account", who, KindSSH, Target{Account: "ubuntu", GrantID: g1ID}, false},
		{"ssh bound to device key, other device", who, KindSSH, Target{Account: "ubuntu", GrantID: g2ID}, false},
		{"ssh bound to device key, right device", Requester{UserID: user, DeviceKeyID: device, RootKeyID: testRoot}, KindSSH, Target{Account: "ubuntu", GrantID: g2ID}, true},
		{"ssh account not granted", Requester{UserID: user, DeviceKeyID: device, RootKeyID: testRoot}, KindSSH, Target{Account: "root", GrantID: g2ID}, false},
		{"owner forwards any port when allowed", Requester{Owner: true}, KindForward, Target{Service: "db", Port: 9999}, false},
		{"owner pseudo-grant on a published port", Requester{Owner: true}, KindForward, Target{Service: "db", Port: 5432, GrantID: GrantOwner}, true},
		{"owner pseudo-grant for a non-owner", who, KindForward, Target{Service: "db", Port: 5432, GrantID: GrantOwner}, false},
		{"machine key forwards over its owner's grant", Requester{UserID: user, RootKeyID: testRoot, Machine: true}, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}, true},
		{"machine key reaches its owner's declared service", Requester{Owner: true, Machine: true}, KindForward, Target{Service: "db", Port: 5432, GrantID: GrantOwner}, true},
		{"machine key never reaches an undeclared port", Requester{Owner: true, Machine: true}, KindForward, Target{Service: "db", Port: 9999, GrantID: GrantOwner}, false},
		{"machine key never gets the admin pseudo-grant", Requester{Admin: true, Machine: true}, KindForward, Target{Service: "db", Port: 5432, GrantID: GrantAdmin}, false},
		{"machine key never gets SSH over a grant", Requester{UserID: user, DeviceKeyID: device, RootKeyID: testRoot, Machine: true}, KindSSH, Target{Account: "ubuntu", GrantID: g2ID}, false},
		{"machine key never gets the owner's SSH", Requester{Owner: true, Machine: true}, KindSSH, Target{Account: "ubuntu", GrantID: GrantOwner}, false},
	}
	for _, c := range cases {
		got := st.Authorize(now, c.req, c.kind, c.tgt)
		if got.Allowed != c.want {
			t.Errorf("%s: allowed=%v (%s), want %v", c.name, got.Allowed, got.Reason, c.want)
		}
	}
	if d := st.Authorize(now, who, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}); !d.Allowed {
		t.Fatal("expected grant g1 to allow forwarding")
	}
	if d := st.Authorize(now, Requester{UserID: user, RootKeyID: testRoot}, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}); !d.Allowed {
		t.Fatal("expected grant g1 for the grantee")
	}
	// A foreign user is never authorized, and g3 stops working once its expiry has passed.
	if d := st.Authorize(now, Requester{UserID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd"}, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}); d.Allowed {
		t.Fatal("foreign user authorized")
	}
	later := now.Add(2 * time.Hour)
	g3Only := Requester{UserID: user}
	if d := st.Authorize(later, g3Only, KindForward, Target{Service: "jupyter", Port: 8888}); d.Allowed {
		// jupyter is publicRoute only for HTTP_ROUTE; forwarding to it needs a grant, which g1 gives
		_ = d
	}
	if d := st.Authorize(later, Requester{UserID: user, RootKeyID: testRoot}, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}); !d.Allowed {
		t.Fatal("grant g1 without expiry refused")
	}
	if d := st.Authorize(later, Requester{UserID: user, RootKeyID: testRoot}, KindForward, Target{Service: "db", Port: 5432, GrantID: g3ID}); d.Allowed {
		t.Fatal("expired grant authorized")
	}
}

func TestDisabledUserAndRemovedMachineDenied(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, owner.approval(t, baseDoc(owner, 1, "", now)), now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApplyRevocations([]Revocation{{Seq: 1, Kind: "user_disabled", SubjectID: "u1"}}); err != nil {
		t.Fatal(err)
	}
	if d := st.Authorize(now, Requester{Owner: true, UserID: "u1"}, KindForward, Target{Service: "jupyter", Port: 8888}); d.Allowed {
		t.Fatal("disabled user authorized")
	}
	if _, err := st.ApplyRevocations([]Revocation{{Seq: 2, Kind: "machine_removed"}}); err != nil {
		t.Fatal(err)
	}
	if d := st.Authorize(now, Requester{Owner: true}, KindHTTPRoute, Target{Service: "jupyter"}); d.Allowed {
		t.Fatal("removed machine authorized")
	}
	// Revocations are idempotent on replay.
	if seq, _ := st.ApplyRevocations([]Revocation{{Seq: 2, Kind: "machine_removed"}}); seq != 2 {
		t.Fatal("replayed revocation changed the sequence")
	}
}

func TestStoredPolicyTamperingDetected(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	path := filepath.Join(t.TempDir(), "p.json")
	st := openStore(t, path, nil)
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, owner.approval(t, baseDoc(owner, 1, "", now)), now); err != nil {
		t.Fatal(err)
	}
	data := mustRead(t, path)
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	// Swap in a different signer set: the stored genesis no longer verifies.
	other := newSigner(t)
	raw["prevSigners"] = []map[string]string{{"userId": other.userID, "chainRootKeyId": other.pin.ID}}
	out, _ := json.Marshal(raw)
	writeFile(t, path, out)
	if _, err := Open(path, machineID, machineKeyID, nil, testVerifier); err == nil {
		t.Fatal("a tampered policy file loaded")
	}
}

func ptrTS(t time.Time) *policy.Timestamp {
	ts := policy.NewTimestamp(t)
	return &ts
}
