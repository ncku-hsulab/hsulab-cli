//go:build connect2

package policystore

import (
	"crypto/ed25519"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
)

func TestMeshNeighbor(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	local, owner, device, machine, portal := newSigner(t), newSigner(t), newSigner(t), newSigner(t), newSigner(t)
	localDoc := baseDoc(local, 1, "", now)
	s := &Store{doc: &localDoc, state: policy.MachineState{
		MachineID: machineID, MachineKeyID: machineKeyID, OwnerUserID: local.userID, Kind: "PERSONAL",
	}}
	cache := directory.NewCache(func() time.Time { return now })
	var keys directory.KeySet
	if err := keys.AcceptOrigin(directory.PortalKeys{Keys: []directory.JWK{{KID: portal.pin.ID, X: policy.EncodeBase64URL(portal.pub)}}}); err != nil {
		t.Fatal(err)
	}
	cache.SetMeshSignerTrust(&keys, s.RevokedKeys)
	s.SetDirectory(cache)
	put := func(current string) {
		t.Helper()
		if err := cache.Put(directory.Snapshot{
			IssuedAt:   now.Format(time.RFC3339),
			Users:      []directory.User{{ID: owner.userID, Status: "ACTIVE", Roles: []string{labRole}, PasskeyKeyIDs: []string{owner.pin.ID}}},
			ChainRoots: []directory.ChainRoot{{UserID: owner.userID, RootKeyID: current}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	put(owner.pin.ID)
	encode := func(v any) []byte {
		t.Helper()
		out, err := jcs.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	expiry := now.Add(10 * time.Minute)
	body := encode(map[string]string{
		"type": "hsulab.mesh-signer/1", "userId": owner.userID, "rootKeyId": owner.pin.ID, "keyId": device.pin.ID,
		"issuedAt": now.Format(time.RFC3339), "expiresAt": expiry.Format(time.RFC3339),
	})
	attestation := directory.MeshSignerProof{KID: portal.pin.ID, Body: string(body), Signature: policy.EncodeBase64URL(ed25519.Sign(portal.priv, body))}
	doc := docs.Policy{
		Type: docs.PolicyType, Machine: g2ID, Version: 1, Salt: policy.EncodeBase64URL(make([]byte, 32)), Grants: []docs.Grant{},
		Enrollment: &docs.Enrollment{Owner: owner.userID, Name: "desktop", Kind: "PERSONAL", KeyID: machine.pin.ID},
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
		CardProof: encode(proof), PublicKey: machine.pub, SignerPublicKey: device.pub, SignerProof: encode(attestation),
		RootKeyId: owner.pin.ID, GrantId: "shared",
	}
	card, pin, peer, until, err := s.MeshNeighbor(m, now)
	if err != nil || card != proof.Card || pin.ID != machine.pin.ID || peer.Kind != "machine" || peer.DeviceKey != machine.pin.ID ||
		peer.Owner != owner.userID || peer.User != owner.userID || peer.ChainRootKeyID != owner.pin.ID ||
		!slices.Equal(peer.Roles, []string{labRole}) || !until.Equal(expiry) {
		t.Fatal("valid neighbor or directory identity lost", err)
	}
	reject := func(input *controlv1.MeshNeighbor) {
		t.Helper()
		if _, _, _, _, err := s.MeshNeighbor(input, now); err == nil {
			t.Fatal("accepted invalid neighbor")
		}
	}
	reject(nil)
	for _, change := range []func(*controlv1.MeshNeighbor){
		func(n *controlv1.MeshNeighbor) { n.SignerPublicKey = local.pub },
		func(n *controlv1.MeshNeighbor) { n.PublicKey = local.pub },
		func(n *controlv1.MeshNeighbor) { n.SignerProof = nil },
		func(n *controlv1.MeshNeighbor) { n.RootKeyId = local.pin.ID },
		func(n *controlv1.MeshNeighbor) { n.CardProof = append(n.CardProof, ' ') },
		func(n *controlv1.MeshNeighbor) {
			p := proof
			p.Card.Enrollment.Name = "edited"
			n.CardProof = encode(p)
		},
		func(n *controlv1.MeshNeighbor) {
			p := proof
			p.Chains = []policy.ChainProof{{Links: []policy.Envelope{local.link}}}
			n.CardProof = encode(p)
		},
	} {
		n := proto.Clone(m).(*controlv1.MeshNeighbor)
		change(n)
		reject(n)
	}
	for _, id := range []string{machine.pin.ID, device.pin.ID} {
		s.state.RevokedKeys = policy.Revocations{}.With(owner.userID, id, policy.RevokedKey{})
		reject(m)
		// Another member's revocation of the same key does not count.
		s.state.RevokedKeys = policy.Revocations{}.With(local.userID, id, policy.RevokedKey{})
		if _, _, _, _, err := s.MeshNeighbor(m, now); err != nil {
			t.Fatal("another member's revocation closed the neighbor", err)
		}
	}
	// The root only names the chain (PROTOCOL.md 12.35).
	s.state.RevokedKeys = policy.Revocations{}.With(owner.userID, owner.pin.ID, policy.RevokedKey{})
	if _, _, peer, _, err := s.MeshNeighbor(m, now); err != nil || peer.ChainRootKeyID != owner.pin.ID {
		t.Fatal("a revoked root closed a neighbor whose signer is live", err)
	}
	s.state.RevokedKeys = nil
	s.state.OwnerUserID = owner.userID
	reject(m)
	s.state.OwnerUserID = local.userID
	put(local.pin.ID)
	reject(m)
	now = expiry
	put(owner.pin.ID)
	reject(m)
}
