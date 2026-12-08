package policystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// signerAs is newSigner with a chosen user ID: a self-signed root link that names userID. Anyone can mint such a
// chain, so a genesis signed by it claims userID without that user's key.
func signerAs(t *testing.T, userID string) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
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

// A genesis that claims the local owner must be signed by the owner's pinned root; a look-alike chain with the
// same user ID is refused. The owner's own genesis for another machine is accepted.
func TestVerifyTargetRequiresPinnedOwnerChain(t *testing.T) {
	now := time.Now().UTC()
	victim := newSigner(t)
	local, err := Open(filepath.Join(t.TempDir(), "local.json"), machineID, machineKeyID, []policy.SignerChain{victim.chain()}, testVerifier)
	if err != nil {
		t.Fatal(err)
	}
	noise := make([]byte, 32)
	noise[3] = 9

	ownDoc := baseDoc(victim, 1, "", now)
	ownDoc.NoiseKeyID = policy.KeyIDFor(noise)
	ownGenesis := victim.approvalWith(t, ownDoc, make([]byte, 32), noise)
	if err := local.VerifyTarget(machineID, ownGenesis, noise); err != nil {
		t.Fatalf("the owner's own genesis refused: %v", err)
	}

	lookalike := signerAs(t, victim.userID)
	forgedDoc := baseDoc(lookalike, 1, "", now)
	forgedDoc.NoiseKeyID = policy.KeyIDFor(noise)
	forged := lookalike.approvalWith(t, forgedDoc, make([]byte, 32), noise)
	if err := local.VerifyTarget(machineID, forged, noise); err == nil {
		t.Fatal("a genesis signed by a look-alike chain for the owner's user ID was accepted")
	}

	// A genesis for an unrelated owner is not the local owner's to judge: it is anchored by the directory instead
	// (PROTOCOL.md 12.8). Without a fresh snapshot it is refused, and with one it is accepted once a signer is that
	// owner's Passkey.
	other := newSigner(t)
	otherDoc := baseDoc(other, 1, "", now)
	otherDoc.NoiseKeyID = policy.KeyIDFor(noise)
	otherGenesis := other.approvalWith(t, otherDoc, make([]byte, 32), noise)
	if err := local.VerifyTarget(machineID, otherGenesis, noise); !errors.Is(err, ErrTargetDirectoryStale) {
		t.Fatalf("another owner's genesis without a directory: %v, want ErrTargetDirectoryStale", err)
	}
	local.SetDirectory(fakeDirectory{ok: true, passkeys: []string{other.pin.ID}})
	if err := local.VerifyTarget(machineID, otherGenesis, noise); err != nil {
		t.Fatalf("another owner's anchored genesis refused: %v", err)
	}
}
