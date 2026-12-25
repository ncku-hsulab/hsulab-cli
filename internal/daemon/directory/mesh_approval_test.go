package directory

import (
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

func TestVerifyLabApproval(t *testing.T) {
	now := vectorNow
	portal, device := newPortalKey(t), newPortalKey(t)
	var keys KeySet
	if err := keys.AcceptOrigin(PortalKeys{Keys: []JWK{portal.jwk}}); err != nil {
		t.Fatal(err)
	}
	b := labApprovalBody{
		meshSignerBody: meshSignerBody{
			Type: "hsulab.mesh-approval/1", UserID: "11111111-2222-4333-8444-555555555555",
			RootKeyID: policy.KeyIDFor([]byte("root")), KeyID: device.jwk.KID,
			IssuedAt: policy.NewTimestamp(now), ExpiresAt: policy.NewTimestamp(now.Add(10 * time.Minute)),
		},
		MachineID: "11111111-2222-4333-8444-666666666666", Version: 2,
		PolicyHash: policy.HashBase64URL([]byte("document")), PublicKey: device.jwk.X,
	}
	sign := func(body labApprovalBody) MeshSignerProof {
		t.Helper()
		raw, err := jcs.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return MeshSignerProof(portal.sign(t, string(raw)))
	}
	valid := sign(b)
	sig := policy.Signature{Type: policy.KeyTypeEd25519, KeyID: device.jwk.KID}
	for _, version := range []uint64{0, 2} {
		key, until, err := keys.VerifyLabApproval(valid, b.MachineID, b.PolicyHash, version, sig, now)
		if err != nil || key.ID != sig.KeyID || !until.Equal(b.ExpiresAt.Time) {
			t.Fatal("valid receipt refused", err)
		}
	}
	reject := func(p MeshSignerProof, version uint64, at time.Time) {
		t.Helper()
		if _, _, err := keys.VerifyLabApproval(p, b.MachineID, b.PolicyHash, version, sig, at); err == nil {
			t.Fatal("invalid receipt accepted")
		}
	}
	reject(valid, 3, now)
	reject(valid, 2, b.ExpiresAt.Time)
	reject(valid, 2, b.IssuedAt.Add(-time.Second))
	reject(MeshSignerProof(portal.sign(t, " "+valid.Body)), 2, now)
	bad := valid
	bad.Signature = portal.sign(t, "other").Signature
	reject(bad, 2, now)
	for _, change := range []func(*labApprovalBody){
		func(d *labApprovalBody) { d.Version = 0 },
		func(d *labApprovalBody) { d.MachineID = d.UserID },
		func(d *labApprovalBody) { d.Type = "hsulab.mesh-signer/1" },
		func(d *labApprovalBody) { d.PolicyHash = policy.HashBase64URL(nil) },
		func(d *labApprovalBody) { d.PublicKey = portal.jwk.X },
		func(d *labApprovalBody) { d.RootKeyID = "" },
		func(d *labApprovalBody) { d.KeyID = portal.jwk.KID; d.PublicKey = portal.jwk.X },
		func(d *labApprovalBody) { d.ExpiresAt = policy.NewTimestamp(now.Add(11 * time.Minute)) },
	} {
		altered := b
		change(&altered)
		reject(sign(altered), 0, now)
	}
}
