//go:build connect2

package policystore

import (
	"crypto/ed25519"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// revokedFixture is an owner with two signing keys, the chain root and a laptop, and this machine enrolled by the root.
type revokedFixture struct {
	t            *testing.T
	st           *Store
	root, laptop signer
	links        []policy.Envelope
	head         string
	now          time.Time
}

func newRevokedFixture(t *testing.T) revokedFixture {
	t.Helper()
	f := revokedFixture{t: t, root: newSigner(t), laptop: newSigner(t), now: time.Now()}
	f.st = openStore(t, filepath.Join(t.TempDir(), "policy.json"), nil)
	f.st.SetDirectory(fakeDirectory{ok: true, passkeys: []string{f.root.pin.ID}})
	if _, err := f.st.InstallGenesis([]policy.SignerChain{f.root.chain()}, f.root.approval(t, baseDoc(f.root, 1, "", f.now)), f.now); err != nil {
		t.Fatal(err)
	}
	return f.withLinks(f.root.link, deviceLink(t, f.root, f.root.link, 1, f.laptop.pub, make([]byte, 32)))
}

// withLinks is the fixture with another chain of the same root.
func (f revokedFixture) withLinks(links ...policy.Envelope) revokedFixture {
	f.t.Helper()
	head, err := policy.LinkHeadHash(links[len(links)-1])
	if err != nil {
		f.t.Fatal(err)
	}
	f.links, f.head = links, head
	return f
}

// revoke records that key was revoked after both links of the chain.
func (f revokedFixture) revoke(key signer) {
	f.t.Helper()
	if err := f.st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: f.root.userID, KeyID: key.pin.ID, RevokedAtChainSeq: 2, RevokedAtHeadHash: f.head}}); err != nil {
		f.t.Fatal(err)
	}
}

// machine is a view entry enrolled by enroller, with one version of its rules per signer. edit may change the rules.
func (f revokedFixture) machine(id, name, addr string, pub ed25519.PublicKey, enroller signer, edit func(*docs.Policy), signers ...signer) *controlv1.MeshMachine {
	f.t.Helper()
	g := baseDoc(f.root, 1, "", f.now)
	g.MachineID, g.MachineKeyID = id, policy.KeyIDFor(pub)
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		f.t.Fatal(err)
	}
	payload, err := policy.NewApprovalPayload(g, policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: f.root.userID, ChainSeq: uint64(len(f.links)), PrevHash: f.head,
		NewKey: pin.Ref("machine"), NoiseKey: encodeRaw(make([]byte, 32)), Label: "machine", Kind: policy.KindMachine,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	sig, err := policy.SignEd25519(enroller.pin, enroller.priv, payload)
	if err != nil {
		f.t.Fatal(err)
	}
	env := policy.NewEnvelope(payload, sig)
	env.Chains = []policy.ChainProof{{Links: f.links}}
	genesis, err := env.Canonical()
	if err != nil {
		f.t.Fatal(err)
	}
	m := &controlv1.MeshMachine{MachineId: id, Address: addr, PublicKey: pub, GenesisPolicy: genesis}
	p := docs.Policy{Type: docs.PolicyType, Machine: id, Salt: encodeRaw(make([]byte, 32)), Grants: []docs.Grant{}, Enrollment: &docs.Enrollment{Owner: f.root.userID, Kind: "PERSONAL", Name: name, KeyID: pin.ID}}
	if edit != nil {
		edit(&p)
	}
	for _, by := range signers {
		p.Version++
		m.Policies = append(m.Policies, f.signRules(by, p))
		p.PrevHash = policy.HashBase64URL(labJSON(f.t, p))
	}
	return m
}

// signRules is one version of a machine's rules as Connect stores it: the signature covers the commitment to them.
func (f revokedFixture) signRules(by signer, p docs.Policy) []byte {
	f.t.Helper()
	commitment, err := docs.CommitmentFor(p)
	if err != nil {
		f.t.Fatal(err)
	}
	env, err := policy.DecodeEnvelope(by.sign(f.t, commitment, f.links))
	if err != nil {
		f.t.Fatal(err)
	}
	env.Payload = policy.EncodeBase64URL(labJSON(f.t, p))
	raw, err := env.Canonical()
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func (f revokedFixture) snapshot(heads map[string]docs.Head, machines ...*controlv1.MeshMachine) (docs.Snapshot, []string, error) {
	f.t.Helper()
	snap, peers, err := f.st.MeshSnapshot(&controlv1.MeshView{Machines: machines}, heads)
	ids := slices.Sorted(maps.Keys(peers))
	if err == nil && !slices.Equal(ids, slices.Sorted(maps.Keys(snap.Machines))) {
		f.t.Fatal("the machines and their directory facts differ")
	}
	return snap, ids, err
}

// PROTOCOL.md 12.35, rules 1 and 2.
func TestMeshRevokedSignerHistory(t *testing.T) {
	f := newRevokedFixture(t)
	root, laptop := f.root, f.laptop
	local := f.machine(machineID, "laptop", "10.77.1.10", make([]byte, 32), root, nil, laptop, root)
	oldSigner := f.machine(g1ID, "desktop", "10.77.1.11", newSigner(t).pub, root, nil, laptop, root)
	enrolled := f.machine(g2ID, "server", "10.77.1.12", newSigner(t).pub, laptop, nil, root)
	closed := f.machine(g3ID, "gpu", "10.77.1.13", newSigner(t).pub, root, nil, root, laptop)
	before, ids, err := f.snapshot(nil, local, oldSigner, enrolled, closed)
	if err != nil || len(ids) != 4 {
		t.Fatal("fixture refused", err)
	}
	old := docs.Head{Version: 1, Hash: policy.HashBase64URL(mustPayload(t, closed.Policies[0]))}
	f.revoke(laptop)

	if _, ids, err = f.snapshot(before.Heads, local, oldSigner); err != nil || len(ids) != 2 {
		t.Fatal("a revoked key in the history closed a machine", err)
	}
	if _, ids, err = f.snapshot(before.Heads, local, enrolled); err != nil || len(ids) != 2 {
		t.Fatal("a revoked enrolling key closed a machine", err)
	}
	snap, ids, err := f.snapshot(map[string]docs.Head{"machine/" + g3ID: old}, local, oldSigner, enrolled, closed)
	if err != nil || !slices.Equal(ids, []string{machineID, g1ID, g2ID}) {
		t.Fatal("expected only the machine whose newest rules the revoked key signed to close", ids, err)
	}
	if policy.CodeOf(snap.Refused[g3ID]) != policy.CodeSignerRevoked || snap.Heads["machine/"+g3ID] != old {
		t.Fatal("wrong reason or head for the closed machine", snap.Refused)
	}
	if keys := f.st.MeshLoginKeys(closed, root.userID, root.pin.ID); len(keys) != 0 {
		t.Fatal("rules by a revoked key still prove login keys")
	}
	if _, _, err = f.snapshot(nil, f.machine(machineID, "laptop", "10.77.1.10", make([]byte, 32), root, nil, root, laptop)); policy.CodeOf(err) != policy.CodeSignerRevoked {
		t.Fatal("this machine accepted newest rules by a revoked key", err)
	}

	// A live key signs again.
	if _, ids, err = f.snapshot(before.Heads, local, f.resign(closed, root)); err != nil || len(ids) != 2 {
		t.Fatal("signing again did not open the machine", err)
	}
}

// resign appends a version with the same rules, signed by who.
func (f revokedFixture) resign(m *controlv1.MeshMachine, who signer) *controlv1.MeshMachine {
	f.t.Helper()
	last := mustPayload(f.t, m.Policies[len(m.Policies)-1])
	p := docs.Policy{
		Type: docs.PolicyType, Machine: m.MachineId, Salt: encodeRaw(make([]byte, 32)), Version: uint64(len(m.Policies)) + 1, PrevHash: policy.HashBase64URL(last), Grants: []docs.Grant{},
		Enrollment: &docs.Enrollment{Owner: f.root.userID, Kind: "PERSONAL", Name: "gpu", KeyID: policy.KeyIDFor(m.PublicKey)},
	}
	return &controlv1.MeshMachine{
		MachineId: m.MachineId, Address: m.Address, PublicKey: m.PublicKey, GenesisPolicy: m.GenesisPolicy,
		Policies: append(slices.Clone(m.Policies), f.signRules(who, p)),
	}
}

func mustPayload(t *testing.T, wire []byte) []byte {
	t.Helper()
	env, err := policy.DecodeEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.DecodeBase64URL(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// PROTOCOL.md 12.35, rule 4: the machines stay and the live key still logs in.
func TestMeshRevokedRootKeepsMachines(t *testing.T) {
	f := newRevokedFixture(t)
	local := f.machine(machineID, "laptop", "10.77.1.10", make([]byte, 32), f.root, nil, f.root, f.laptop)
	other := f.machine(g1ID, "desktop", "10.77.1.11", newSigner(t).pub, f.root, nil, f.root, f.laptop)
	keys := func() []string { return f.st.MeshLoginKeys(other, f.root.userID, f.root.pin.ID) }
	if got := keys(); !slices.Equal(got, []string{f.root.pin.ID, f.laptop.pin.ID}) {
		t.Fatal("fixture login keys", got)
	}
	f.revoke(f.root)
	snap, peers, err := f.st.MeshSnapshot(&controlv1.MeshView{Machines: []*controlv1.MeshMachine{local, other}}, nil)
	if err != nil || len(snap.Machines) != 2 || peers[g1ID].ChainRootKeyID != f.root.pin.ID {
		t.Fatal("a revoked root closed the machines", err)
	}
	if got := keys(); !slices.Equal(got, []string{f.laptop.pin.ID}) {
		t.Fatal("expected only the live key to log in", got)
	}
}

// PROTOCOL.md 12.35, rule 4: a link by a revoked root counts only below its position and on the chain it was revoked in.
func TestMeshRevokedRootAddsNothing(t *testing.T) {
	f := newRevokedFixture(t)
	thief := newSigner(t)
	late := f.withLinks(f.root.link, f.links[1], deviceLink(t, f.root, f.links[1], 2, thief.pub, make([]byte, 32)))
	fork := f.withLinks(f.root.link, deviceLink(t, f.root, f.root.link, 1, thief.pub, make([]byte, 32)))
	machine := func(f revokedFixture, by signer) *controlv1.MeshMachine {
		return f.machine(g1ID, "desktop", "10.77.1.11", newSigner(t).pub, f.root, nil, by)
	}
	added, forked := machine(late, f.laptop), machine(fork, thief)
	for _, m := range []*controlv1.MeshMachine{added, forked} {
		if len(f.st.MeshLoginKeys(m, f.root.userID, f.root.pin.ID)) == 0 {
			t.Fatal("fixture refused before the revocation")
		}
	}
	f.revoke(f.root)
	if f.st.MeshLoginKeys(added, f.root.userID, f.root.pin.ID) != nil {
		t.Fatal("a key the root added after its revocation logs in")
	}
	if f.st.MeshLoginKeys(forked, f.root.userID, f.root.pin.ID) != nil {
		t.Fatal("a key on a fork of the chain logs in")
	}
}

// Facts of another machine that do not hold leave out that machine only.
func TestMeshLeavesOutOneMachine(t *testing.T) {
	f := newRevokedFixture(t)
	local := f.machine(machineID, "laptop", "10.77.1.10", make([]byte, 32), f.root, nil, f.root)
	good := f.machine(g1ID, "desktop", "10.77.1.11", newSigner(t).pub, f.root, nil, f.root)
	pub := newSigner(t).pub
	entry := func(edit func(*docs.Policy)) *controlv1.MeshMachine {
		return f.machine(g2ID, "server", "10.77.1.12", pub, f.root, edit, f.root)
	}
	receipt := entry(nil)
	receipt.Approvals = [][]byte{nil}
	noGenesis := entry(nil)
	noGenesis.GenesisPolicy = nil
	for name, bad := range map[string]*controlv1.MeshMachine{
		"other owner": entry(func(p *docs.Policy) { p.Enrollment.Owner = newSigner(t).userID }),
		"other kind":  entry(func(p *docs.Policy) { p.Enrollment.Kind = KindLabMachine }),
		"receipt":     receipt,
		"no genesis":  noGenesis,
	} {
		t.Run(name, func(t *testing.T) {
			snap, ids, err := f.snapshot(nil, local, bad, good)
			if err != nil || !slices.Equal(ids, []string{machineID, g1ID}) || snap.Refused[g2ID] == nil {
				t.Fatal("one machine stopped the others", ids, err)
			}
			if _, ok := snap.Heads["machine/"+g2ID]; ok {
				t.Fatal("the head of a machine that was left out moved")
			}
		})
	}
	for name, edit := range map[string]func(*docs.Policy){
		"owner": func(p *docs.Policy) { p.Enrollment.Owner = newSigner(t).userID },
		"kind":  func(p *docs.Policy) { p.Enrollment.Kind = KindLabMachine },
	} {
		if _, _, err := f.snapshot(nil, f.machine(machineID, "laptop", "10.77.1.10", make([]byte, 32), f.root, edit, f.root), good); err == nil {
			t.Fatal("this machine's own fault did not refuse the view", name)
		}
	}
	revoke := func(user string) {
		t.Helper()
		if err := f.st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: user, KeyID: policy.KeyIDFor(good.PublicKey), RevokedAtChainSeq: 2, RevokedAtHeadHash: f.head}}); err != nil {
			t.Fatal(err)
		}
	}
	revoke(newSigner(t).userID)
	if _, ids, err := f.snapshot(nil, local, good); err != nil || len(ids) != 2 {
		t.Fatal("another member's revocation closed the machine", ids, err)
	}
	// A machine key that its owner revoked closes that machine whatever signed its rules.
	revoke(f.root.userID)
	if _, ids, err := f.snapshot(nil, local, good, entry(nil)); err != nil || !slices.Equal(ids, []string{machineID, g2ID}) {
		t.Fatal("a revoked machine key was accepted or stopped the others", ids, err)
	}
}

// A machine that is left out for the directory's facts keeps the head it had before the view.
func TestMeshLeaveOutKeepsPreviousHead(t *testing.T) {
	const key = "machine/" + g1ID
	old, seen := docs.Head{Version: 1, Hash: "old"}, docs.Head{Version: 2, Hash: "new"}
	snap := docs.Snapshot{Machines: map[string]docs.Member{g1ID: {}}, Refused: map[string]error{}, Heads: map[string]docs.Head{key: seen}}
	leaveOut(&snap, g1ID, map[string]docs.Head{key: old}, errMeshTrust)
	if len(snap.Machines) != 0 || !errors.Is(snap.Refused[g1ID], errMeshTrust) || snap.Heads[key] != old {
		t.Fatalf("%+v", snap)
	}
}

// A genesis enrolls exactly one machine with one key.
func TestVerifyMeshGenesis(t *testing.T) {
	f := newRevokedFixture(t)
	m := f.machine(g1ID, "desktop", "10.77.1.11", newSigner(t).pub, f.root, nil, f.root)
	pin, err := policy.NewEd25519Key(m.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if ap, err := f.st.verifyMeshGenesis(f.st.verifier, g1ID, m.GenesisPolicy, pin); err != nil || ap.Genesis.MachineID != g1ID {
		t.Fatal(err)
	}
	if _, err := f.st.verifyMeshGenesis(f.st.verifier, g2ID, m.GenesisPolicy, pin); err == nil {
		t.Fatal("the genesis enrolled another machine")
	}
	if _, err := f.st.verifyMeshGenesis(f.st.verifier, g1ID, m.GenesisPolicy, newSigner(t).pin); err == nil {
		t.Fatal("the genesis enrolled another key")
	}
	owner := f.root.userID
	f.st.state.RevokedKeys = policy.Revocations{}.With(owner, pin.ID, policy.RevokedKey{})
	if _, err := f.st.verifyMeshGenesis(f.st.verifier, g1ID, m.GenesisPolicy, pin); err == nil {
		t.Fatal("the owner revoked the key of a personal machine")
	}
}

func TestOwnerChain(t *testing.T) {
	owner, other := newSigner(t), newSigner(t)
	g := baseDoc(owner, 1, "", time.Now())
	g.Signers = []policy.SignerChain{other.chain(), owner.chain()}
	if chain, ok := ownerChain(fakeDirectory{ok: true, passkeys: []string{owner.pin.ID, other.pin.ID}}, g); !ok || chain != owner.chain() {
		t.Fatal("not the owner's chain", chain)
	}
	if _, ok := ownerChain(fakeDirectory{ok: true, passkeys: []string{other.pin.ID}}, g); ok {
		t.Fatal("a chain that the directory does not bind to the owner")
	}
}
