package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// The fixture builds what a deployment verifies: an owner whose self-signed root device link pins
// the chain, a CLI device linked under that root with its Noise key, and a machine genesis signed by
// the owner's chain. The store is a real policystore, so Authorize, the overlay and device binding
// are the production rules.

const (
	fxMachineID = "11111111-2222-4333-8444-555555555555"
	fxGrantID   = "aaaaaaaa-1111-4111-8111-111111111111"
	fxGrantID2  = "bbbbbbbb-1111-4111-8111-222222222222"
)

var fxVerifier = policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}

type owner struct {
	userID string
	pin    policy.PinnedKey
	priv   ed25519.PrivateKey
	root   policy.Envelope
}

func newOwner(t *testing.T) owner {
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
	return owner{userID: userID, pin: pin, priv: priv, root: policy.NewEnvelope(payload, sig)}
}

// proofFor links a device (Ed25519 public key) with Noise key n under the owner's root.
func (o owner) proofFor(t *testing.T, devicePub ed25519.PublicKey, n noise.Keypair) []policy.Envelope {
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

// genesisDoc is version 1 of the machine policy with the given SSH settings and grants.
func (o owner) genesis(t *testing.T, machine noise.Keypair, ssh policy.SSHPolicy, grants []policy.Grant, mutate ...func(*policy.MachinePolicy)) []byte {
	t.Helper()
	if ssh.AccountMap == nil {
		ssh.AccountMap = []policy.AccountMap{}
	}
	if ssh.SharedServer.Groups == nil {
		ssh.SharedServer.Groups = []string{}
	}
	doc := policy.MachinePolicy{
		Type: policy.TypeMachinePolicy, MachineID: fxMachineID, MachineKeyID: fxMachineKeyID,
		NoiseKeyID: policy.KeyIDFor(machine.Public), Version: 1, Kind: "PERSONAL", OwnerUserID: o.userID,
		Signers:       []policy.SignerChain{{UserID: o.userID, RootKeyID: o.pin.ID}},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH:           ssh,
		Services:      []policy.Service{{Name: "jupyter", Protocol: "TCP", Port: 8888}},
		Grants:        grants,
		IssuedAt:      policy.NewTimestamp(time.Now().UTC()),
	}
	for _, m := range mutate {
		m(&doc)
	}
	return o.approvalFor(t, doc, machine.Public)
}

// world is one owner, one CLI device, and the machine's verified policy store.
type world struct {
	owner       owner
	device      noise.Keypair
	devicePub   ed25519.PublicKey
	deviceKeyID string
	proof       []policy.Envelope
	store       *policystore.Store
}

func newWorld(t *testing.T, sshFor func(o owner) policy.SSHPolicy, grants func(o owner) []policy.Grant, mutate ...func(*policy.MachinePolicy)) world {
	t.Helper()
	o := newOwner(t)
	machine, err := noise.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	device, err := noise.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	devPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gs := grants(o)
	for i := range gs {
		// "self" binds the grant to the test device's key, which is known only here.
		if gs[i].DeviceKey == "self" {
			gs[i].DeviceKey = policy.KeyIDFor(devPub)
		}
	}
	genesis := o.genesis(t, machine, sshFor(o), gs, mutate...)
	st, err := policystore.Open(filepath.Join(t.TempDir(), "policy.json"), fxMachineID, fxMachineKeyID, nil, fxVerifier)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InstallGenesis([]policy.SignerChain{{UserID: o.userID, RootKeyID: o.pin.ID}}, genesis, time.Now()); err != nil {
		t.Fatalf("install genesis: %v", err)
	}
	// Every user is ACTIVE in a fresh snapshot (user grants need it, PROTOCOL.md 12.1c H4).
	st.SetDirectory(activeDir{})
	return world{
		owner: o, device: device, devicePub: devPub, deviceKeyID: policy.KeyIDFor(devPub),
		proof: o.proofFor(t, devPub, device), store: st,
	}
}

// sshOn is an SSH policy with Portal-certificate login on and one account map entry for the owner.
func sshOn(o owner) policy.SSHPolicy {
	return policy.SSHPolicy{
		Enabled: true, PortalCert: true,
		AccountMap:   []policy.AccountMap{{Grantee: policy.Grantee{Type: "user", ID: o.userID, ChainRootKeyID: o.pin.ID}, Accounts: []string{"alice", "bob"}}},
		SharedServer: policy.SharedServer{Groups: []string{}},
	}
}

// userGrant gives a person (the owner's chain here) SSH with the accounts named.
func userGrant(id string, o owner, accounts []string, device string) policy.Grant {
	if accounts == nil {
		accounts = []string{}
	}
	g := policy.Grant{
		ID: id, Grantee: policy.Grantee{Type: "user", ID: o.userID, ChainRootKeyID: o.pin.ID},
		Permissions: []string{"SSH"}, SSHAccounts: accounts,
	}
	if device != "" {
		g.DeviceKey = device
	}
	return g
}

// requester is the requester a proof verifies to, as the store sees it.
func (w world) requester(t *testing.T) policystore.Requester {
	t.Helper()
	req, err := w.store.VerifyRequester(w.proof, w.device.Public)
	if err != nil {
		t.Fatalf("verify requester: %v", err)
	}
	return req
}

// fakeRunner records system calls and answers from a script.
type fakeRunner struct {
	mu     sync.Mutex
	calls  []string
	fail   map[string]error
	output map[string]string
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{fail: map[string]error{}, output: map[string]string{}}
}

func (f *fakeRunner) key(name string, args []string) string {
	return strings.TrimSpace(name + " " + strings.Join(args, " "))
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := f.key(name, args)
	f.calls = append(f.calls, k)
	return f.fail[k]
}

func (f *fakeRunner) Output(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := f.key(name, args)
	f.calls = append(f.calls, k)
	if err := f.fail[k]; err != nil {
		return nil, err
	}
	return []byte(f.output[k]), nil
}

func (f *fakeRunner) called(k string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == k {
			return true
		}
	}
	return false
}

// sshdRoot is a temporary root with an sshd_config that includes drop-ins, as Debian and macOS ship.
func sshdRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	cfg := filepath.Join(root, "etc", "ssh", "sshd_config")
	if err := writeFile(cfg, []byte("Include /etc/ssh/sshd_config.d/*.conf\n")); err != nil {
		t.Fatal(err)
	}
	return root
}

// caLine is a stand-in CA public key line for tests.
func caLine() []byte {
	return []byte(fmt.Sprintf("ssh-ed25519 %s hsulab-test-ca\n", "AAAAC3NzaC1lZDI1NTE5AAAAIKEYqtwDHchbhZb7ZwWtV6wXGfTcRbqwqTg3oWe0dF5J"))
}

// approvalFor builds the enrollment approval bundle for doc (PROTOCOL.md 12.1a): the MACHINE link is the root's next
// chain entry for the zero Ed25519 key, which the fixture's machine key ID names, with the given Noise key.
func (o owner) approvalFor(t *testing.T, doc policy.MachinePolicy, noisePub []byte) []byte {
	t.Helper()
	rootPayload, err := policy.DecodeBase64URL(o.root.Payload)
	if err != nil {
		t.Fatal(err)
	}
	machine, err := policy.NewEd25519Key(make([]byte, 32))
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

// activeDir lists every user as an ACTIVE member of a snapshot that is fresh for an hour, with no roles, no
// administrators and no Passkey bindings.
type activeDir struct{}

func (activeDir) Member(string) ([]string, bool)        { return nil, true }
func (activeDir) IsAdmin(string, string) bool           { return false }
func (activeDir) ChainRootCurrent(string, string) bool  { return true }
func (activeDir) ChainRootReplaced(string, string) bool { return false }
func (activeDir) UserDisabled(string) bool              { return false }
func (activeDir) Username(string) (string, bool)        { return "", false }
func (activeDir) AdminChains() ([]policy.SignerChain, time.Time, bool) {
	return nil, time.Time{}, false
}
func (activeDir) PasskeyBound(string, string) bool      { return false }
func (activeDir) PasskeyKeyIDs(string) ([]string, bool) { return nil, true }
func (activeDir) FreshUntil() (time.Time, bool)         { return time.Now().Add(time.Hour), true }
