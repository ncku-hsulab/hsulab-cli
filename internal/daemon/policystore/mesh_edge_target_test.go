//go:build connect2

package policystore

import (
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
)

func TestMeshVerifyEdgeTarget(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	owner, device, machine, portal, edge := newSigner(t), newSigner(t), newSigner(t), newSigner(t), newSigner(t)
	cache := directory.NewCache(func() time.Time { return now })
	var keys directory.KeySet
	if err := keys.AcceptOrigin([]directory.JWK{{KID: portal.pin.ID, X: policy.EncodeBase64URL(portal.pub)}}); err != nil {
		t.Fatal(err)
	}
	revoked := map[string]policy.RevokedKey{}
	cache.SetMeshSignerTrust(&keys, func() map[string]policy.RevokedKey { return revoked })
	if err := cache.Put(directory.Snapshot{
		IssuedAt:   now.Format(time.RFC3339),
		Users:      []directory.User{{ID: owner.userID, Status: "ACTIVE", PasskeyKeyIDs: []string{owner.pin.ID}}},
		ChainRoots: []directory.ChainRoot{{UserID: owner.userID, RootKeyID: owner.pin.ID}},
	}); err != nil {
		t.Fatal(err)
	}
	encode := func(v any) []byte {
		t.Helper()
		raw, err := jcs.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	attest := func(at time.Time) []byte {
		body := encode(map[string]string{
			"type": "hsulab.mesh-signer/1", "userId": owner.userID, "rootKeyId": owner.pin.ID, "keyId": device.pin.ID,
			"issuedAt": at.Format(time.RFC3339), "expiresAt": at.Add(10 * time.Minute).Format(time.RFC3339),
		})
		return encode(directory.MeshSignerProof{KID: portal.pin.ID, Body: string(body), Signature: policy.EncodeBase64URL(ed25519.Sign(portal.priv, body))})
	}
	doc := docs.Policy{
		Type: docs.PolicyType, Machine: g2ID, Version: 1, Salt: policy.EncodeBase64URL(make([]byte, 32)), Grants: []docs.Grant{},
		Enrollment: &docs.Enrollment{Owner: owner.userID, Name: "server", Kind: "PERSONAL", KeyID: machine.pin.ID, Address: netip.MustParseAddr("10.77.1.50")},
	}
	commitment, err := docs.CommitmentFor(doc)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(device.pin, device.priv, encode(commitment))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := docs.ExtractCardProof(policy.NewEnvelope(encode(doc), sig))
	if err != nil {
		t.Fatal(err)
	}
	m := &controlv1.MeshNeighbor{
		MachineId: doc.Machine, GrantId: "terminal", Dial: true, CardProof: encode(proof),
		PublicKey: machine.pub, RootKeyId: owner.pin.ID, SignerPublicKey: device.pub, SignerProof: attest(now),
	}
	check := func(want time.Time) {
		t.Helper()
		card, pin, until, err := VerifyEdgeTarget(m, edge.pin.ID, cache, policy.Verifier{}, now)
		if err != nil || card != proof.Card || pin.ID != machine.pin.ID || !until.Equal(want) {
			t.Fatalf("target or validity mismatch: %v, %v", until, err)
		}
	}
	check(now.Add(directory.CacheTTL))
	m.SignerProof = attest(now.Add(-9 * time.Minute))
	check(now.Add(time.Minute))
	reject := func(input *controlv1.MeshNeighbor, key string) {
		t.Helper()
		if _, _, _, err := VerifyEdgeTarget(input, key, cache, policy.Verifier{}, now); err == nil {
			t.Fatal("accepted invalid service destination")
		}
	}
	reject(nil, edge.pin.ID)
	reject(m, machine.pin.ID)
	reject(m, device.pin.ID)
	for _, modify := range []func(*controlv1.MeshNeighbor){
		func(n *controlv1.MeshNeighbor) { n.MachineId = machineID },
		func(n *controlv1.MeshNeighbor) { n.MachineId = "" },
		func(n *controlv1.MeshNeighbor) { n.GrantId = "" },
		func(n *controlv1.MeshNeighbor) { n.Dial = false },
		func(n *controlv1.MeshNeighbor) { n.Reciprocal = true },
		func(n *controlv1.MeshNeighbor) { n.CardProof = encode(doc) },
		func(n *controlv1.MeshNeighbor) {
			n.CardProof = encode(map[string]any{"card": proof.Card, "signatures": proof.Signatures, "policyHash": proof.PolicyHash, "policy": doc})
		},
		func(n *controlv1.MeshNeighbor) { n.SignerProof = nil },
		func(n *controlv1.MeshNeighbor) { n.PublicKey = owner.pub },
	} {
		other := proto.Clone(m).(*controlv1.MeshNeighbor)
		modify(other)
		reject(other, edge.pin.ID)
	}
	revoked[device.pin.ID] = policy.RevokedKey{}
	reject(m, edge.pin.ID)
	delete(revoked, device.pin.ID)
	m.SignerProof = attest(now)
	now = now.Add(directory.CacheTTL)
	reject(m, edge.pin.ID)
}
