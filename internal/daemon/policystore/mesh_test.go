//go:build connect2

package policystore

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

func TestMeshEnrollmentTrust(t *testing.T) {
	owner := newSigner(t)
	now := time.Now()
	st := openStore(t, filepath.Join(t.TempDir(), "policy.json"), nil)
	dir := fakeDirectory{ok: true, passkeys: []string{owner.pin.ID}, roles: []string{labRole}}
	st.SetDirectory(dir)
	genesis := owner.approval(t, baseDoc(owner, 1, "", now))
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, genesis, now); err != nil {
		t.Fatal(err)
	}
	makeEntry := func(id, label, addr string, pub []byte, signer signer) *controlv1.MeshMachine {
		g := baseDoc(signer, 1, "", now)
		g.MachineID, g.MachineKeyID = id, policy.KeyIDFor(pub)
		approval := signer.approvalWith(t, g, pub, make([]byte, 32))
		d := docs.Policy{Type: docs.PolicyType, Version: 1, Machine: id, Grants: []docs.Grant{}, Enrollment: &docs.Enrollment{Owner: signer.userID, Kind: g.Kind, Name: label, KeyID: g.MachineKeyID}}
		raw, err := jcs.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := policy.SignEd25519(signer.pin, signer.priv, raw)
		if err != nil {
			t.Fatal(err)
		}
		env := policy.NewEnvelope(raw, sig)
		env.Chains = []policy.ChainProof{{Links: []policy.Envelope{signer.link}}}
		signed, err := env.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		return &controlv1.MeshMachine{MachineId: id, Address: addr, PublicKey: pub, GenesisPolicy: approval, Policies: [][]byte{signed}}
	}
	local := makeEntry(machineID, "laptop", "10.77.1.10", make([]byte, 32), owner)
	other := makeEntry(g2ID, "desktop", "10.77.1.11", newSigner(t).pub, owner)
	view := &controlv1.MeshView{Machines: []*controlv1.MeshMachine{local, other}}
	snap, peers, err := st.MeshSnapshot(view, nil)
	if err != nil || peers[g2ID].Owner != owner.userID || peers[g2ID].ChainRootKeyID != owner.pin.ID || len(snap.Machines) != 2 {
		t.Fatal("verified chain not accepted", err)
	}
	view.Machines[1] = makeEntry(g2ID, "desktop", "10.77.1.11", other.PublicKey, signerAs(t, owner.userID))
	if snap, peers, err := st.MeshSnapshot(view, nil); err != nil || len(snap.Machines) != 1 || len(peers) != 1 || snap.Refused[g2ID] == nil {
		t.Fatal("substituted owner root accepted, or it stopped this machine", err)
	}
	view.Machines[1] = other
	st.SetDirectory(fakeDirectory{})
	if _, _, err = st.MeshSnapshot(view, snap.Heads); err == nil {
		t.Fatal("accepted stale owner facts")
	}
}
