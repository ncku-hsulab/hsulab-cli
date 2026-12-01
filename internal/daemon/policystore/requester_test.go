package policystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// deviceLink adds a CLI device under the owner's root: the root key signs the link, and the link
// carries the device's X25519 static key.
func deviceLink(t *testing.T, owner signer, prev policy.Envelope, seq uint64, device ed25519.PublicKey, noise []byte) policy.Envelope {
	t.Helper()
	raw, err := policy.DecodeBase64URL(prev.Payload)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(device)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: owner.userID, ChainSeq: seq,
		PrevHash: policy.HashBase64URL(raw), NewKey: pin.Ref("cli"),
		NoiseKey: encodeRaw(noise), Label: "cli",
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(owner.pin, owner.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewEnvelope(payload, sig)
}

// proofFixture is an owner whose root is pinned by a policy that grants the owner's device g1
// (forward to db:5432). It returns the store and the device's chain proof.
type proofFixture struct {
	st     *Store
	owner  signer
	proof  []policy.Envelope
	device ed25519.PublicKey
	noise  []byte
	now    time.Time
}

func newProofFixture(t *testing.T) proofFixture {
	t.Helper()
	now := time.Now().UTC()
	owner := newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	v1 := owner.approval(t, baseDoc(owner, 1, "", now))
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, now); err != nil {
		t.Fatal(err)
	}
	doc2 := baseDoc(owner, 2, headOf(t, v1), now)
	doc2.Grants = []policy.Grant{{
		ID: g1ID, Grantee: policy.Grantee{Type: "user", ID: owner.userID, ChainRootKeyID: owner.pin.ID},
		Permissions: []string{"FORWARD"}, SSHAccounts: []string{},
	}}
	if _, err := st.Accept(owner.envelope(t, doc2), now); err != nil {
		t.Fatal(err)
	}
	devPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	noise := make([]byte, 32)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	dev := deviceLink(t, owner, owner.link, 1, devPub, noise)
	return proofFixture{st: st, owner: owner, proof: []policy.Envelope{owner.link, dev}, device: devPub, noise: noise, now: now}
}

func TestVerifyRequesterAcceptsChainProofForPinnedRoot(t *testing.T) {
	f := newProofFixture(t)
	req, err := f.st.VerifyRequester(f.proof, f.noise)
	if err != nil {
		t.Fatalf("valid proof refused: %v", err)
	}
	if req.UserID != f.owner.userID || req.RootKeyID != f.owner.pin.ID || req.DeviceKeyID != policy.KeyIDFor(f.device) {
		t.Fatalf("requester = %+v", req)
	}
	if !req.Owner {
		t.Fatal("the pinned signer's device is not the owner")
	}
	if d := f.st.Authorize(f.now, req, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}); !d.Allowed {
		t.Fatalf("granted device refused: %s", d.Reason)
	}
}

func TestVerifyRequesterRefusesOtherNoiseKey(t *testing.T) {
	f := newProofFixture(t)
	other := make([]byte, 32)
	other[0] = 1
	if _, err := f.st.VerifyRequester(f.proof, other); err == nil {
		t.Fatal("a handshake with another static key was accepted for the device")
	}
}

// A grant pinned to a different chain root never matches, even for the same user ID.
func TestWrongRootRefusedByGrant(t *testing.T) {
	f := newProofFixture(t)
	req, err := f.st.VerifyRequester(f.proof, f.noise)
	if err != nil {
		t.Fatal(err)
	}
	req.RootKeyID = testRoot // as if the chain root were someone else's
	if d := f.st.Authorize(f.now, req, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}); d.Allowed {
		t.Fatal("grant pinned to another root matched")
	}
}

// Revoking the device key by chain position stops its links from verifying afterwards.
func TestRevokedDeviceRefused(t *testing.T) {
	f := newProofFixture(t)
	if _, err := f.st.ApplyRevocations([]Revocation{{Seq: 1, Kind: "device_key", SubjectID: policy.KeyIDFor(f.device), RevokedAtChainSeq: 2}}); err != nil {
		t.Fatal(err)
	}
	req, err := f.st.VerifyRequester(f.proof, f.noise)
	if err != nil {
		t.Fatalf("link before the revocation position should still verify: %v", err)
	}
	if d := f.st.Authorize(f.now, req, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}); d.Allowed {
		t.Fatal("revoked device authorized")
	}
	// Revoking the root at position 0 invalidates the device's link, which the root signed.
	if _, err := f.st.ApplyRevocations([]Revocation{{Seq: 2, Kind: "device_key", SubjectID: f.owner.pin.ID, RevokedAtChainSeq: 0}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.VerifyRequester(f.proof, f.noise); err == nil {
		t.Fatal("a link signed by a root revoked at position 0 verified")
	}
}

func TestVerifyTargetChecksGenesisNoiseKey(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	noise := make([]byte, 32)
	noise[5] = 7
	doc := baseDoc(owner, 1, "", now)
	doc.NoiseKeyID = policy.KeyIDFor(noise)
	genesis := owner.approvalWith(t, doc, make([]byte, 32), noise)
	if err := st.VerifyTarget(machineID, genesis, noise); err != nil {
		t.Fatalf("genesis refused: %v", err)
	}
	wrong := make([]byte, 32)
	if err := st.VerifyTarget(machineID, genesis, wrong); err == nil {
		t.Fatal("a Noise key other than the genesis noiseKeyId was accepted")
	}
	if err := st.VerifyTarget("22222222-2222-4222-8222-222222222222", genesis, noise); err == nil {
		t.Fatal("genesis of another machine was accepted")
	}
}

// machineLink adds a MACHINE device link under the owner's root: the machine's Ed25519 key is never a signer, it
// only names a key and its Noise key (PROTOCOL 12.1a). A LAB machine's key is linked this way into an admin's chain.
func machineLink(t *testing.T, owner signer, prev policy.Envelope, seq uint64, machine ed25519.PublicKey, noise []byte) policy.Envelope {
	t.Helper()
	raw, err := policy.DecodeBase64URL(prev.Payload)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(machine)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: owner.userID, ChainSeq: seq,
		PrevHash: policy.HashBase64URL(raw), NewKey: pin.Ref("machine"),
		NoiseKey: encodeRaw(noise), Label: "machine", Kind: policy.KindMachine,
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(owner.pin, owner.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewEnvelope(payload, sig)
}

// A MACHINE key (a LAB machine's key, linked into its administrator's chain) proves its chain, but it is not the
// owner: it gets no owner-level forward, even when its chain is the owner's, and no admin standing.
func TestMachineLinkRequesterGetsNoOwnerPower(t *testing.T) {
	f := newProofFixture(t)
	machinePub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	machineNoise := make([]byte, 32)
	if _, err := rand.Read(machineNoise); err != nil {
		t.Fatal(err)
	}
	link := machineLink(t, f.owner, f.owner.link, 1, machinePub, machineNoise)
	req, err := f.st.VerifyRequester([]policy.Envelope{f.owner.link, link}, machineNoise)
	if err != nil {
		t.Fatalf("valid MACHINE proof refused: %v", err)
	}
	if req.LinkKind != policy.KindMachine {
		t.Fatalf("LinkKind = %q, want MACHINE", req.LinkKind)
	}
	if req.Owner || req.Admin || len(req.Roles) != 0 {
		t.Fatalf("MACHINE requester has owner/admin standing: %+v", req)
	}
	if d := f.st.Authorize(f.now, req, KindForward, Target{Service: "db", Port: 5432, GrantID: GrantOwner}); d.Allowed {
		t.Fatalf("MACHINE requester got an owner tunnel (%s)", d.Reason)
	}
	if d := f.st.Authorize(f.now, req, KindForward, Target{Service: "db", Port: 5432}); d.Allowed {
		t.Fatalf("MACHINE requester got an ownerRequest tunnel (%s)", d.Reason)
	}
	// A user device of the same chain still is the owner.
	dev := deviceLink(t, f.owner, f.owner.link, 1, f.device, f.noise)
	devReq, err := f.st.VerifyRequester([]policy.Envelope{f.owner.link, dev}, f.noise)
	if err != nil || !devReq.Owner || devReq.LinkKind != "" {
		t.Fatalf("user device requester = %+v, %v", devReq, err)
	}
}
