//go:build connect2

package policystore

import (
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
)

func labJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := jcs.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func labReceipt(t *testing.T, portal, admin signer, now time.Time, id string, version uint64, hash string) []byte {
	t.Helper()
	body := labJSON(t, map[string]any{
		"type": "hsulab.mesh-approval/1", "machineId": id, "version": version, "policyHash": hash,
		"userId": admin.userID, "rootKeyId": policy.KeyIDFor([]byte(admin.userID)), "keyId": admin.pin.ID, "publicKey": policy.EncodeBase64URL(admin.pub),
		"issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(10 * time.Minute).Format(time.RFC3339),
	})
	return labJSON(t, directory.MeshSignerProof{KID: portal.pin.ID, Body: string(body), Signature: policy.EncodeBase64URL(ed25519.Sign(portal.priv, body))})
}

func TestMeshLabHistory(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	enroller, portal, old, active := newSigner(t), newSigner(t), newSigner(t), newSigner(t)
	s := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	g := baseDoc(enroller, 1, "", now)
	g.Kind = KindLabMachine
	genesis := enroller.approval(t, g)
	if _, err := s.InstallGenesis(g.Signers, genesis, now); err != nil {
		t.Fatal(err)
	}
	var keys directory.KeySet
	if err := keys.AcceptOrigin(directory.PortalKeys{Keys: []directory.JWK{{KID: portal.pin.ID, X: policy.EncodeBase64URL(portal.pub)}}}); err != nil {
		t.Fatal(err)
	}
	// No current administrator is available. Portal's receipt attests who
	// signed the newest rules, so a retired key keeps its recorded decision.
	cache := directory.NewCache(time.Now)
	cache.SetMeshSignerTrust(&keys, nil)
	s.SetDirectory(cache)
	s.state.RevokedKeys = policy.Revocations{g.OwnerUserID: {enroller.pin.ID: {}, old.pin.ID: {}}}
	m := &controlv1.MeshMachine{MachineId: machineID, Address: "10.77.1.4", GenesisPolicy: genesis, PublicKey: make([]byte, 32)}
	view := &controlv1.MeshView{Machines: []*controlv1.MeshMachine{m}}
	p := docs.Policy{
		Type: docs.PolicyType, Machine: machineID, Grants: []docs.Grant{}, Salt: policy.EncodeBase64URL(make([]byte, 32)),
		Enrollment: &docs.Enrollment{Owner: g.OwnerUserID, Kind: g.Kind, Name: "gpu", KeyID: machineKeyID},
	}
	for _, admin := range []signer{old, active} {
		p.Version++
		commitment, err := docs.CommitmentFor(p)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := policy.SignEd25519(admin.pin, admin.priv, labJSON(t, commitment))
		if err != nil {
			t.Fatal(err)
		}
		m.Approvals = append(m.Approvals, labReceipt(t, portal, admin, now, machineID, p.Version, commitment.PolicyHash))
		m.Policies = append(m.Policies, labJSON(t, policy.NewEnvelope(labJSON(t, p), sig)))
		p.PrevHash = commitment.PolicyHash
	}
	snap, peers, err := s.MeshSnapshot(view, nil)
	if err != nil || snap.Heads["machine/"+machineID].Hash != p.PrevHash || peers[machineID].Kind != "shared" {
		t.Fatal("LAB history refused", err)
	}
	broken, err := policy.DecodeEnvelope(m.Policies[1])
	if err != nil {
		t.Fatal(err)
	}
	broken.Signatures[0].Signature = policy.EncodeBase64URL(make([]byte, ed25519.SignatureSize))
	other := g
	other.IssuedAt = policy.NewTimestamp(now.Add(-time.Second))
	for _, change := range []func(*controlv1.MeshMachine){
		func(v *controlv1.MeshMachine) { v.Approvals = nil },
		func(v *controlv1.MeshMachine) { v.Approvals[1] = v.Approvals[0] },
		func(v *controlv1.MeshMachine) { v.Policies[1] = labJSON(t, broken) },
		func(v *controlv1.MeshMachine) { v.GenesisPolicy = enroller.approval(t, other) },
		func(v *controlv1.MeshMachine) { v.GenesisPolicy = nil },
	} {
		v := proto.CloneOf(view)
		change(v.Machines[0])
		if _, _, err := s.MeshSnapshot(v, nil); err == nil {
			t.Fatal("invalid history accepted")
		}
	}
	// The enroller's revocations do not reach the machine: it ends by removal alone (PROTOCOL.md 12.35 rule 5).
	s.state.RevokedKeys = s.state.RevokedKeys.With(g.OwnerUserID, machineKeyID, policy.RevokedKey{})
	if _, _, err := s.MeshSnapshot(view, nil); err != nil {
		t.Fatal("the enroller's revocation closed the lab machine", err)
	}
	s.removed = true
	if _, _, err := s.MeshSnapshot(view, nil); err == nil {
		t.Fatal("removed machine accepted")
	}
}

func TestMeshLabNeighbor(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	local, registrar, admin, machine, portal := newSigner(t), newSigner(t), newSigner(t), newSigner(t), newSigner(t)
	g := baseDoc(local, 1, "", now)
	s := &Store{doc: &g, state: policy.MachineState{
		MachineID: machineID, MachineKeyID: machineKeyID, OwnerUserID: local.userID, Kind: g.Kind,
	}}
	var keys directory.KeySet
	if err := keys.AcceptOrigin(directory.PortalKeys{Keys: []directory.JWK{{KID: portal.pin.ID, X: policy.EncodeBase64URL(portal.pub)}}}); err != nil {
		t.Fatal(err)
	}
	cache := directory.NewCache(func() time.Time { return now })
	cache.SetMeshSignerTrust(&keys, s.RevokedKeys)
	if err := cache.Put(directory.Snapshot{
		IssuedAt:   now.Format(time.RFC3339),
		Users:      []directory.User{{ID: registrar.userID, Status: "ACTIVE", Roles: []string{labRole}, Admin: true, PasskeyKeyIDs: []string{registrar.pin.ID}}},
		ChainRoots: []directory.ChainRoot{{UserID: registrar.userID, RootKeyID: registrar.pin.ID}},
	}); err != nil {
		t.Fatal(err)
	}
	s.SetDirectory(cache)
	p := docs.Policy{
		Type: docs.PolicyType, Machine: g2ID, Version: 1, Grants: []docs.Grant{}, Salt: policy.EncodeBase64URL(make([]byte, 32)),
		Enrollment: &docs.Enrollment{Owner: registrar.userID, Kind: KindLabMachine, Name: "gpu", KeyID: machine.pin.ID},
	}
	commitment, err := docs.CommitmentFor(p)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(admin.pin, admin.priv, labJSON(t, commitment))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := docs.ExtractCardProof(policy.NewEnvelope(labJSON(t, p), sig))
	if err != nil {
		t.Fatal(err)
	}
	m := &controlv1.MeshNeighbor{
		Dial: true, GrantId: g1ID, PublicKey: machine.pub, CardProof: labJSON(t, proof),
		SignerProof: labReceipt(t, portal, admin, now, p.Machine, p.Version, proof.PolicyHash),
	}
	card, pin, peer, until, err := s.MeshNeighbor(m, now)
	if err != nil || card != proof.Card || pin.ID != machine.pin.ID || !until.Equal(now.Add(10*time.Minute)) {
		t.Fatal("verified lab target refused", err)
	}
	if peer.Kind != "shared" || peer.DeviceKey != pin.ID || peer.User != "" || peer.Owner != "" || peer.ChainRootKeyID != "" || len(peer.Roles) != 0 {
		t.Fatal("lab machine inherited a personal identity or role")
	}
	// It belongs to no person, so its registrar's revocations do not reach it (PROTOCOL.md 12.35 rule 5).
	s.state.RevokedKeys = policy.Revocations{}.With(registrar.userID, machine.pin.ID, policy.RevokedKey{})
	if _, _, _, _, err := s.MeshNeighbor(m, now); err != nil {
		t.Fatal("the registrar's revocation closed the lab machine", err)
	}
	for name, change := range map[string]func(*controlv1.MeshNeighbor){
		"missing": func(n *controlv1.MeshNeighbor) { n.SignerProof = nil },
		"other machine": func(n *controlv1.MeshNeighbor) {
			n.SignerProof = labReceipt(t, portal, admin, now, g3ID, p.Version, proof.PolicyHash)
		},
		"other hash": func(n *controlv1.MeshNeighbor) {
			n.SignerProof = labReceipt(t, portal, admin, now, p.Machine, p.Version, policy.HashBase64URL(nil))
		},
		"other signer": func(n *controlv1.MeshNeighbor) {
			n.SignerProof = labReceipt(t, portal, registrar, now, p.Machine, p.Version, proof.PolicyHash)
		},
		"expired": func(n *controlv1.MeshNeighbor) {
			n.SignerProof = labReceipt(t, portal, admin, now.Add(-10*time.Minute), p.Machine, p.Version, proof.PolicyHash)
		},
		"personal root":    func(n *controlv1.MeshNeighbor) { n.RootKeyId = registrar.pin.ID },
		"personal key":     func(n *controlv1.MeshNeighbor) { n.SignerPublicKey = registrar.pub },
		"target as source": func(n *controlv1.MeshNeighbor) { n.Dial = false },
		"reciprocal":       func(n *controlv1.MeshNeighbor) { n.Reciprocal = true },
		"altered card": func(n *controlv1.MeshNeighbor) {
			bad := proof
			bad.Card.Enrollment.Owner = local.userID
			n.CardProof = labJSON(t, bad)
		},
	} {
		n := proto.CloneOf(m)
		change(n)
		t.Run(name, func(t *testing.T) {
			if _, _, _, _, err := s.MeshNeighbor(n, now); err == nil {
				t.Fatal("invalid lab target accepted")
			}
		})
	}
}
