//go:build connect2

package policystore

import (
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
)

func TestMeshGroupPairs(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	admin, portal, registrar, machine := newSigner(t), newSigner(t), newSigner(t), newSigner(t)
	g := baseDoc(registrar, 1, "", now)
	g.Kind = KindLabMachine
	s := &Store{doc: &g, state: policy.MachineState{MachineID: machineID, MachineKeyID: machineKeyID, Kind: g.Kind, OwnerUserID: g.OwnerUserID}}
	var keys directory.KeySet
	if err := keys.AcceptOrigin([]directory.JWK{{KID: portal.pin.ID, X: policy.EncodeBase64URL(portal.pub)}}); err != nil {
		t.Fatal(err)
	}
	cache := directory.NewCache(func() time.Time { return now })
	cache.SetMeshSignerTrust(&keys, nil)
	s.SetDirectory(cache)
	sign := func(doc any) policy.Envelope {
		t.Helper()
		raw := labJSON(t, doc)
		sig, err := policy.SignEd25519(admin.pin, admin.priv, raw)
		if err != nil {
			t.Fatal(err)
		}
		return policy.NewEnvelope(raw, sig)
	}
	makePair := func(version uint64, prev, remote string) (*controlv1.MeshGroupPair, docs.Head) {
		t.Helper()
		d := docs.Group{Type: docs.GroupType, GroupID: g1ID, Version: version, PrevHash: prev, Name: "GPU", Members: []string{machineID, remote}, Signers: []string{admin.pin.ID}}
		salts, err := docs.NewGroupSalts(d)
		if err != nil {
			t.Fatal(err)
		}
		c, err := docs.GroupCommitmentFor(d, salts)
		if err != nil {
			t.Fatal(err)
		}
		p, err := docs.ExtractPairProof(d, salts, sign(c), machineID, remote)
		if err != nil {
			t.Fatal(err)
		}
		head := docs.Head{Version: version, Hash: policy.HashBase64URL(labJSON(t, c))}
		body := labJSON(t, map[string]any{
			"type": "hsulab.mesh-group-approval/1", "groupId": d.GroupID, "version": version, "groupHash": head.Hash,
			"userId": admin.userID, "rootKeyId": policy.KeyIDFor([]byte(admin.userID)), "keyId": admin.pin.ID, "publicKey": policy.EncodeBase64URL(admin.pub),
			"issuedAt": now.Format(time.RFC3339), "expiresAt": now.Add(10 * time.Minute).Format(time.RFC3339),
		})
		receipt := directory.MeshSignerProof{KID: portal.pin.ID, Body: string(body), Signature: policy.EncodeBase64URL(ed25519.Sign(portal.priv, body))}
		return &controlv1.MeshGroupPair{PairProof: labJSON(t, p), Approval: labJSON(t, receipt)}, head
	}
	first, h1 := makePair(1, "", g3ID)
	second, h2 := makePair(2, h1.Hash, g2ID)
	view := func(pairs ...*controlv1.MeshGroupPair) *controlv1.MeshView {
		return &controlv1.MeshView{GroupPairs: pairs}
	}
	heads := map[string]docs.Head{}
	pairs := s.MeshGroupPairs(view(first, second, second), heads, now)
	if len(pairs[g3ID]) != 0 || len(pairs[g2ID]) != 1 || heads["group/"+g1ID] != h2 || !pairs[g2ID][0].Group.Includes(g1ID, machineID, g2ID) {
		t.Fatal("failed to retain only the latest pair")
	}
	if len(s.MeshGroupPairs(view(second), map[string]docs.Head{}, now)[g2ID]) != 1 {
		t.Fatal("new member unexpectedly required prior versions")
	}
	fork, _ := makePair(2, h1.Hash, g2ID)
	badPrev, _ := makePair(3, h1.Hash, g2ID)
	for _, bad := range []*controlv1.MeshGroupPair{
		nil, first, fork, badPrev,
		{PairProof: second.PairProof, Approval: first.Approval},
		{PairProof: second.PairProof, Approval: labReceipt(t, portal, admin, now, g1ID, h2.Version, h2.Hash)},
		{PairProof: append([]byte(" "), second.PairProof...), Approval: second.Approval},
	} {
		if len(s.MeshGroupPairs(view(bad), heads, now)) != 0 || heads["group/"+g1ID] != h2 {
			t.Fatal("bad group proof accepted or head lost")
		}
	}
	if len(s.MeshGroupPairs(view(second), heads, now.Add(10*time.Minute))) != 0 {
		t.Fatal("expired membership remained valid")
	}

	doc := docs.Policy{
		Type: docs.PolicyType, Machine: g2ID, Version: 1, Salt: policy.EncodeBase64URL(make([]byte, 32)), Grants: []docs.Grant{},
		Enrollment: &docs.Enrollment{Owner: registrar.userID, Kind: KindLabMachine, Name: "gpu", KeyID: machine.pin.ID, Address: netip.MustParseAddr("10.77.1.42")},
	}
	c, err := docs.CommitmentFor(doc)
	if err != nil {
		t.Fatal(err)
	}
	env := sign(c)
	env.Payload = policy.EncodeBase64URL(labJSON(t, doc))
	card, err := docs.ExtractCardProof(env)
	if err != nil {
		t.Fatal(err)
	}
	n := &controlv1.MeshNeighbor{Dial: true, Reciprocal: true, GrantId: g3ID, PublicKey: machine.pub, CardProof: labJSON(t, card), SignerProof: labReceipt(t, portal, admin, now, g2ID, 1, c.PolicyHash)}
	_, _, peer, _, err := s.MeshGroupNeighbor(n, pairs, now)
	if err != nil || peer.Kind != "shared" || peer.DeviceKey != machine.pin.ID || peer.Owner != "" || peer.User != "" || peer.ChainRootKeyID != "" || len(peer.Roles) != 0 {
		t.Fatal("invalid shared identity", err)
	}
	if _, _, _, _, err := s.MeshNeighbor(n, now); err == nil {
		t.Fatal("allowed LAB link without a pair")
	}
	n.Dial = false
	if _, _, _, _, err := s.MeshGroupNeighbor(n, pairs, now); err == nil {
		t.Fatal("wrong LAB dial direction")
	}
}
