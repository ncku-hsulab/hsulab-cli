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

// portalLink adds passkey to the chain in links, signed by Portal's member key instead of a key of the chain.
func portalLink(t *testing.T, portal signer, userID string, links []policy.Envelope, passkey policy.PinnedKey) policy.Envelope {
	t.Helper()
	head, err := policy.LinkHeadHash(links[len(links)-1])
	if err != nil {
		t.Fatal(err)
	}
	if len(links[len(links)-1].Signatures) == 0 {
		head = "" // An implicit Passkey root has no head.
	}
	payload, err := jcs.Marshal(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: userID, ChainSeq: uint64(len(links)), PrevHash: head,
		NewKey: passkey.Ref("passkey"), Label: "passkey",
	})
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewEnvelope(payload, policy.SignPortalLink(portal.priv, payload))
}

// trustMember is a Verifier.MemberKey that knows only portal.
func trustMember(portal signer) func(string) (ed25519.PublicKey, bool) {
	return func(id string) (ed25519.PublicKey, bool) { return portal.pub, id == portal.pin.ID }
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
	if err := f.st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: f.owner.userID, KeyID: policy.KeyIDFor(f.device), RevokedAtChainSeq: 2}}); err != nil {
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
	if err := f.st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: f.owner.userID, KeyID: f.owner.pin.ID}}); err != nil {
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
	// The genesis signer must be a Passkey of its owner in the fresh directory (PROTOCOL.md 12.8, trust anchors).
	st.SetDirectory(fakeDirectory{ok: true, passkeys: []string{owner.pin.ID}})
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

// chainLink adds a device link signed by an existing chain key (signer), not by the root. It is how a device
// adds another device, so a later revocation of the signer can make its links a fork.
func chainLink(t *testing.T, signerPub ed25519.PublicKey, signerPriv ed25519.PrivateKey, userID string, prev policy.Envelope, seq uint64, newPub ed25519.PublicKey, noise []byte) policy.Envelope {
	t.Helper()
	raw, err := policy.DecodeBase64URL(prev.Payload)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := policy.NewEd25519Key(signerPub)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(newPub)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: userID, ChainSeq: seq,
		PrevHash: policy.HashBase64URL(raw), NewKey: pin.Ref("device"),
		NoiseKey: encodeRaw(noise), Label: "device",
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(signer, signerPriv, payload)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewEnvelope(payload, sig)
}

// A device key D signs chain link 2 (F, canonical). It is revoked at chain length 3 with the head after F. A fork
// G that D also signs at position 2 is on another head. Its proof replays without a revoked signature, yet it is
// not the canonical chain, so the daemon refuses it with revoked_signer_fork (PROTOCOL 12.1a, v0.2.0).
func TestRevokedSignerForkRefused(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, owner.approval(t, baseDoc(owner, 1, "", now)), now); err != nil {
		t.Fatal(err)
	}
	ePub, ePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	eNoise := make([]byte, 32)
	eNoise[0] = 1
	e := deviceLink(t, owner, owner.link, 1, ePub, eNoise)
	eKey, err := policy.NewEd25519Key(ePub)
	if err != nil {
		t.Fatal(err)
	}
	fPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fNoise, gNoise := make([]byte, 32), make([]byte, 32)
	fNoise[0], gNoise[0] = 2, 3
	canonical := chainLink(t, ePub, ePriv, owner.userID, e, 2, fPub, fNoise)
	fork := chainLink(t, ePub, ePriv, owner.userID, e, 2, gPub, gNoise)

	fRaw, err := policy.DecodeBase64URL(canonical.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{
		{UserID: owner.userID, KeyID: eKey.ID, RevokedAtChainSeq: 3, RevokedAtHeadHash: policy.HashBase64URL(fRaw)},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.VerifyRequester([]policy.Envelope{owner.link, e, canonical}, fNoise); err != nil {
		t.Fatalf("the canonical chain through the revoked key's links was refused: %v", err)
	}
	_, err = st.VerifyRequester([]policy.Envelope{owner.link, e, fork}, gNoise)
	if policy.CodeOf(err) != policy.CodeRevokedSignerFork {
		t.Fatalf("fork signed by a revoked key: err = %v, want %s", err, policy.CodeRevokedSignerFork)
	}
	_ = now
}
