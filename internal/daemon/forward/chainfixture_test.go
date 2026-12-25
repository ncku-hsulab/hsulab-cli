package forward

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// The fixture builds the documents a real deployment verifies: an owner whose self-signed root
// device link is the pinned chain root, a CLI device linked under that root with its Noise key, a
// machine genesis signed by the owner's chain, and a target store that accepted that genesis.

const (
	fxGrantID = "aaaaaaaa-1111-4111-8111-111111111111"
)

var fxVerifier = policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}

// fxOwner is a person whose root key signs their own chain.
type fxOwner struct {
	userID string
	pin    policy.PinnedKey
	priv   ed25519.PrivateKey
	root   policy.Envelope
}

func newFxOwner(t *testing.T) fxOwner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	userID := uuid.NewString()
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: userID, ChainSeq: 0, NewKey: pin.Ref("root"),
		NoiseKey: policy.EncodeBase64URL(make([]byte, 32)), Label: "root",
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(pin, priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	return fxOwner{userID: userID, pin: pin, priv: priv, root: policy.NewEnvelope(payload, sig)}
}

// proofFor links a CLI device with Noise key n under the owner's root. The returned chain runs from
// the root to the device and is what the device sends as its proof.
func (o fxOwner) proofFor(t *testing.T, devicePub ed25519.PublicKey, n noise.Keypair) []policy.Envelope {
	t.Helper()
	dev, err := policy.NewEd25519Key(devicePub)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.DecodeBase64URL(o.root.Payload)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: o.userID, ChainSeq: 1, PrevHash: policy.HashBase64URL(raw),
		NewKey: dev.Ref("cli"), NoiseKey: policy.EncodeBase64URL(n.Public), Label: "cli",
	}
	payload, err := jcs.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(o.pin, o.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	return []policy.Envelope{o.root, policy.NewEnvelope(payload, sig)}
}

// machineProofFor is what a daemon with the machine key and Noise key n sends as its proof: the owner's chain, then the
// approval bundle that enrolled the machine.
func (o fxOwner) machineProofFor(t *testing.T, machinePub ed25519.PublicKey, n noise.Keypair) []policy.Envelope {
	t.Helper()
	doc := o.doc(n, []policy.Grant{})
	doc.MachineID, doc.MachineKeyID = "22222222-3333-4444-8555-666666666666", policy.KeyIDFor(machinePub)
	bundle, err := policy.DecodeEnvelope(o.approvalFor(t, doc, machinePub, n.Public))
	if err != nil {
		t.Fatal(err)
	}
	return []policy.Envelope{o.root, {Payload: bundle.Payload, Signatures: bundle.Signatures}}
}

// genesis is version 1 of a machine's policy, signed by the owner's chain. It names the machine's
// Noise key and publishes jupyter on 8888 with the given grants.
func (o fxOwner) genesis(t *testing.T, machine noise.Keypair, grants []policy.Grant, edits ...func(*policy.MachinePolicy)) []byte {
	t.Helper()
	doc := o.doc(machine, grants)
	for _, edit := range edits {
		edit(&doc)
	}
	return o.approvalFor(t, doc, make([]byte, 32), machine.Public)
}

func (o fxOwner) doc(machine noise.Keypair, grants []policy.Grant) policy.MachinePolicy {
	return policy.MachinePolicy{
		Type: policy.TypeMachinePolicy, MachineID: fxMachineID, MachineKeyID: fxMachineKeyID,
		NoiseKeyID: policy.KeyIDFor(machine.Public), Version: 1, Kind: "PERSONAL", OwnerUserID: o.userID,
		Signers:       []policy.SignerChain{{UserID: o.userID, RootKeyID: o.pin.ID}},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           policy.SSHPolicy{AccountMap: []policy.AccountMap{}, SharedServer: policy.SharedServer{Groups: []string{}}},
		Services:      []policy.Service{{Name: "jupyter", Protocol: "TCP", Port: 8888}},
		Grants:        grants,
		IssuedAt:      policy.NewTimestamp(time.Now().UTC()),
	}
}

// fxMachineID is the machine the fixture's genesis describes (a valid UUID).
const fxMachineID = "11111111-2222-4333-8444-555555555555"

// fxWorld is one owner, one CLI device, and one target machine with its verified policy store.
type fxWorld struct {
	owner       fxOwner
	target      noise.Keypair
	device      noise.Keypair
	deviceKeyID string
	proof       []policy.Envelope
	genesis     []byte
	targetStore *policystore.Store
}

// newFxWorld builds the world. grantFor sets the grant list from the owner, so a test can pin
// the grant to a different root.
func newFxWorld(t *testing.T, grantFor func(o fxOwner) []policy.Grant, edits ...func(*policy.MachinePolicy)) fxWorld {
	t.Helper()
	o := newFxOwner(t)
	target, device := newKeypair(t), newKeypair(t)
	devPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	genesis := o.genesis(t, target, grantFor(o), edits...)
	st, err := policystore.Open(filepath.Join(t.TempDir(), "policy.json"), fxMachineID, fxMachineKeyID, nil, fxVerifier)
	st.SetDirectory(activeDirectory{}) // every user is ACTIVE in a fresh snapshot (PROTOCOL.md 12.1c, H4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InstallGenesis([]policy.SignerChain{{UserID: o.userID, RootKeyID: o.pin.ID}}, genesis, time.Now()); err != nil {
		t.Fatalf("install genesis: %v", err)
	}
	return fxWorld{
		owner: o, target: target, device: device,
		deviceKeyID: policy.KeyIDFor(devPub), proof: o.proofFor(t, devPub, device),
		genesis: genesis, targetStore: st,
	}
}

// ownerGrant is the grant that lets the owner's device forward to jupyter.
func ownerGrant(o fxOwner) []policy.Grant {
	return []policy.Grant{{
		ID:          fxGrantID,
		Grantee:     policy.Grantee{Type: "user", ID: o.userID, ChainRootKeyID: o.pin.ID},
		Permissions: []string{"FORWARD"}, SSHAccounts: []string{},
	}}
}

// deviceSelf is the requester identity of the fixture's CLI device.
func (w fxWorld) deviceSelf() Self {
	return Self{UserID: w.owner.userID, DeviceKeyID: w.deviceKeyID, Noise: w.device, Proof: w.proof}
}

// clientStore is a verifier with no policy, enough to check genesis documents of other machines.
func clientStore(t *testing.T) *policystore.Store {
	t.Helper()
	st, err := policystore.Open(filepath.Join(t.TempDir(), "client.json"), "", "", nil, fxVerifier)
	st.SetDirectory(activeDirectory{})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// anchoredClientStore is clientStore with the owner's Passkey in a fresh directory, so the owner's genesis documents
// are anchored to a Passkey (PROTOCOL.md 12.8) and their machines can mount.
func anchoredClientStore(t *testing.T, o fxOwner) *policystore.Store {
	t.Helper()
	st := clientStore(t)
	st.SetDirectory(passkeyDir{passkey: o.pin.ID})
	return st
}

// approvalFor builds the enrollment approval bundle for doc (PROTOCOL.md 12.1a). The MACHINE link is the root's next
// chain entry for the given machine and Noise keys. The root signs the bundle and attaches its own link as the chain proof.
func (o fxOwner) approvalFor(t *testing.T, doc policy.MachinePolicy, machinePub, noisePub []byte) []byte {
	t.Helper()
	rootPayload, err := policy.DecodeBase64URL(o.root.Payload)
	if err != nil {
		t.Fatal(err)
	}
	machine, err := policy.NewEd25519Key(machinePub)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: o.userID, ChainSeq: 1, PrevHash: policy.HashBase64URL(rootPayload),
		NewKey: machine.Ref("machine"), NoiseKey: policy.EncodeBase64URL(noisePub), Label: "machine", Kind: policy.KindMachine,
	}
	payload, err := policy.NewApprovalPayload(doc, link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(o.pin, o.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	env := policy.NewEnvelope(payload, sig)
	env.Chains = []policy.ChainProof{{Links: []policy.Envelope{o.root}}}
	data, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// fxMachineKeyID is the key ID of the zero Ed25519 key that the fixtures use as the machine key.
var fxMachineKeyID = policy.KeyIDFor(make([]byte, 32))

// activeDirectory lists every user as ACTIVE in a snapshot that is fresh for an hour, with no roles, administrators
// or Passkey bindings.
type activeDirectory struct{}

func (activeDirectory) Member(string) ([]string, bool)        { return nil, true }
func (activeDirectory) IsAdmin(string, string) bool           { return false }
func (activeDirectory) ChainRootCurrent(string, string) bool  { return true }
func (activeDirectory) ChainRootReplaced(string, string) bool { return false }
func (activeDirectory) UserDisabled(string) bool              { return false }
func (activeDirectory) Username(string) (string, bool)        { return "", false }
func (activeDirectory) AdminChains() ([]policy.SignerChain, time.Time, bool) {
	return nil, time.Time{}, false
}
func (activeDirectory) PasskeyBound(string, string) bool      { return false }
func (activeDirectory) PasskeyKeyIDs(string) ([]string, bool) { return nil, true }
func (activeDirectory) FreshUntil() (time.Time, bool)         { return time.Now().Add(time.Hour), true }
