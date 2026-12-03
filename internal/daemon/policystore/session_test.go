package policystore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// webauthnSign is a software Passkey assertion over payload for testVerifier's RP and origin (UP and UV).
func webauthnSign(t *testing.T, priv *ecdsa.PrivateKey, pin policy.PinnedKey, payload []byte) policy.Signature {
	t.Helper()
	rp := sha256.Sum256([]byte(testVerifier.RPID))
	authData := binary.BigEndian.AppendUint32(append(rp[:], 0x05), 1)
	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": policy.HashBase64URL(payload), "origin": testVerifier.Origins[0], "crossOrigin": false})
	cd := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), cd[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return policy.Signature{
		Type: policy.KeyTypeWebAuthn, KeyID: pin.ID, Signature: policy.EncodeBase64URL(sig),
		AuthenticatorData: policy.EncodeBase64URL(authData), ClientDataJSON: policy.EncodeBase64URL(clientData),
	}
}

// TestSessionSignedPolicySurvivesExpiredDelegation: a version a browser session key signed stays in force after a
// restart, even when its delegation has expired since (PROTOCOL.md 12.3): like revocations, expiry applies at
// acceptance only.
func TestSessionSignedPolicySurvivesExpiredDelegation(t *testing.T) {
	signedAt := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	owner := newSigner(t)

	// The owner's chain: the CLI root, then a Passkey it approved.
	passkeyPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	point, _ := passkeyPriv.PublicKey.Bytes()
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:65]})
	passkey, err := policy.NewWebAuthnKey(cose)
	if err != nil {
		t.Fatal(err)
	}
	rootPayload, _ := policy.DecodeBase64URL(owner.link.Payload)
	linkPayload, _ := jcs.Marshal(policy.DeviceLink{Type: policy.TypeDeviceLink, UserID: owner.userID, ChainSeq: 1, PrevHash: policy.HashBase64URL(rootPayload), NewKey: passkey.Ref("passkey"), Label: "passkey"})
	linkSig, _ := policy.SignEd25519(owner.pin, owner.priv, linkPayload)
	links := []policy.Envelope{owner.link, policy.NewEnvelope(linkPayload, linkSig)}

	// The browser's session key, delegated for two hours around the signature.
	sessionPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sessionPoint, _ := sessionPriv.PublicKey.Bytes()
	session, _ := policy.NewP256Key(sessionPoint)
	delegationPayload, _ := jcs.Marshal(policy.SessionKeyDoc{
		Type: policy.TypeSessionKey, PublicKey: policy.EncodeBase64URL(sessionPoint), KeyID: session.ID, Label: "Safari",
		Nonce: policy.EncodeBase64URL(make([]byte, 32)), IssuedAt: policy.NewTimestamp(signedAt.Add(-time.Hour)), ExpiresAt: policy.NewTimestamp(signedAt.Add(time.Hour)),
	})
	delegation := policy.NewEnvelope(delegationPayload, webauthnSign(t, passkeyPriv, passkey, delegationPayload))

	path := filepath.Join(t.TempDir(), "policy.json")
	st := openStore(t, path, nil)
	v1 := owner.approval(t, baseDoc(owner, 1, "", signedAt))
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, signedAt); err != nil {
		t.Fatalf("genesis: %v", err)
	}
	doc := baseDoc(owner, 2, headOf(t, v1), signedAt)
	doc.Services = doc.Services[:1] // a lower-risk change
	payload, _ := jcs.Marshal(doc)
	digest := sha256.Sum256(payload)
	r, s, _ := ecdsa.Sign(rand.Reader, sessionPriv, digest[:])
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	env := policy.NewEnvelope(payload, policy.Signature{Type: policy.KeyTypeP256, KeyID: session.ID, Signature: policy.EncodeBase64URL(raw)})
	env.Chains = []policy.ChainProof{{Links: links, Delegation: &delegation}}
	data, _ := env.Canonical()
	if _, err := st.Accept(data, signedAt); err != nil {
		t.Fatalf("session-signed version refused: %v", err)
	}

	reopened := openStore(t, path, nil)
	if v, _ := reopened.Version(); v != 2 {
		t.Fatalf("after reopen version = %d", v)
	}
	if _, err := reopened.Policy(); err != nil {
		t.Fatalf("session-signed version not in force after its delegation expired: %v", err)
	}
	if reopened.MachineState().Previous == nil {
		t.Fatal("the reopened state has no previous version for the high-risk rule")
	}
}
