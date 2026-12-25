//go:build connect2

package policystore

import (
	"slices"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

func TestMeshLoginKeys(t *testing.T) {
	f := newProofFixture(t)
	owner, device := f.owner, policy.KeyIDFor(f.device)
	dir := fakeDirectory{ok: true, passkeys: []string{owner.pin.ID}}
	f.st.SetDirectory(dir)
	peer := newSigner(t)
	g := baseDoc(owner, 1, "", f.now)
	g.MachineID, g.MachineKeyID, g.NoiseKeyID = g2ID, peer.pin.ID, policy.KeyIDFor(f.noise)
	entry := &controlv1.MeshMachine{MachineId: g2ID, Address: "10.77.1.16", PublicKey: peer.pub, GenesisPolicy: owner.approvalWith(t, g, peer.pub, f.noise)}
	encode := func(doc any, proof []policy.Envelope, who signer) []byte {
		t.Helper()
		raw, err := jcs.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := policy.SignEd25519(who.pin, who.priv, raw)
		if err != nil {
			t.Fatal(err)
		}
		env := policy.NewEnvelope(raw, sig)
		if proof != nil {
			env.Chains = []policy.ChainProof{{Links: proof}}
		}
		data, err := env.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	prev, err := policy.LinkHeadHash(f.proof[1])
	if err != nil {
		t.Fatal(err)
	}
	machine := policy.DeviceLink{Type: policy.TypeDeviceLink, Kind: policy.KindMachine, UserID: owner.userID, ChainSeq: 2, PrevHash: prev, NewKey: peer.pin.Ref("machine"), Label: "machine", NoiseKey: encodeRaw(f.noise)}
	link, err := policy.DecodeEnvelope(encode(machine, nil, owner))
	if err != nil {
		t.Fatal(err)
	}
	links := append(slices.Clone(f.proof), link)
	d := docs.Policy{Type: docs.PolicyType, Version: 1, Machine: g2ID, Grants: []docs.Grant{}, Enrollment: &docs.Enrollment{KeyID: peer.pin.ID, Kind: "PERSONAL", Owner: owner.userID, Name: "laptop"}}
	entry.Policies = [][]byte{encode(d, links, owner)}
	get := func() []string { return f.st.MeshLoginKeys(entry, owner.userID, owner.pin.ID) }
	if got := get(); !slices.Equal(got, []string{owner.pin.ID, device}) {
		t.Fatalf("expected two user signing keys, got %d", len(got))
	}
	if len(f.st.MeshLoginKeys(entry, peer.userID, owner.pin.ID)) > 0 || len(f.st.MeshLoginKeys(entry, owner.userID, peer.pin.ID)) > 0 {
		t.Fatal("wrong owner or root accepted")
	}
	entry.Policies[0] = encode(d, links, peer)
	if len(get()) > 0 {
		t.Fatal("machine-signed policy accepted")
	}
	entry.Policies[0] = encode(d, links, owner)
	f.st.SetDirectory(fakeDirectory{})
	if len(get()) > 0 {
		t.Fatal("stale directory accepted")
	}
	f.st.SetDirectory(dir)
	if err = f.st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: owner.userID, KeyID: device, RevokedAtChainSeq: 3}}); err != nil {
		t.Fatal(err)
	}
	if got := get(); !slices.Equal(got, []string{owner.pin.ID}) {
		t.Fatal("revoked CLI device remained or owner lost")
	}
	if err = f.st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: owner.userID, KeyID: owner.pin.ID}}); err != nil {
		t.Fatal(err)
	}
	if len(get()) > 0 {
		t.Fatal("rules signed by the revoked root still prove login keys")
	}
}
