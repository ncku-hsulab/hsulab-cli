package policystore

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// Web terminal keys on the target (PROTOCOL.md 12.8, "Requester proof v2 (target side)").

// softPasskey is a software Passkey (ES256) for testVerifier's RP.
type softPasskey struct {
	priv *ecdsa.PrivateKey
	pin  policy.PinnedKey
	cose []byte
}

func newSoftPasskey(t *testing.T) softPasskey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, _ := priv.PublicKey.Bytes()
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:65]})
	pin, err := policy.NewWebAuthnKey(cose)
	if err != nil {
		t.Fatal(err)
	}
	return softPasskey{priv: priv, pin: pin, cose: cose}
}

func (p softPasskey) sign(t *testing.T, payload []byte) policy.Signature {
	t.Helper()
	return webauthnSign(t, p.priv, p.pin, payload)
}

// softSessionKey is a browser session key (P-256) that a Passkey delegates (PROTOCOL.md 12.3).
type softSessionKey struct {
	priv  *ecdsa.PrivateKey
	pin   policy.PinnedKey
	point []byte
}

func newSoftSessionKey(t *testing.T) softSessionKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, _ := priv.PublicKey.Bytes()
	pin, err := policy.NewP256Key(point)
	if err != nil {
		t.Fatal(err)
	}
	return softSessionKey{priv: priv, pin: pin, point: point}
}

func (k softSessionKey) sign(t *testing.T, payload []byte) policy.Signature {
	t.Helper()
	digest := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return policy.Signature{Type: policy.KeyTypeP256, KeyID: k.pin.ID, Signature: policy.EncodeBase64URL(raw)}
}

// delegation is the session key's hsulab.session-key/1 envelope, signed by passkey at issued.
func (k softSessionKey) delegation(t *testing.T, passkey softPasskey, issued time.Time, lifetime time.Duration) policy.Envelope {
	t.Helper()
	payload, err := jcs.Marshal(policy.SessionKeyDoc{
		Type: policy.TypeSessionKey, PublicKey: policy.EncodeBase64URL(k.point), KeyID: k.pin.ID, Label: "Safari",
		Nonce: policy.EncodeBase64URL(make([]byte, 32)), IssuedAt: policy.NewTimestamp(issued), ExpiresAt: policy.NewTimestamp(issued.Add(lifetime)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewEnvelope(payload, passkey.sign(t, payload))
}

// browserKey is a terminal's Ed25519 key and X25519 Noise key.
type browserKey struct {
	pin   policy.PinnedKey
	noise []byte
}

func newBrowserKey(t *testing.T) browserKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	n, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return browserKey{pin: pin, noise: n.PublicKey().Bytes()}
}

// doc is the hsulab.terminal-key/1 payload for userID on machine, issued at issued for lifetime.
func (k browserKey) doc(t *testing.T, userID, machine string, issued time.Time, lifetime time.Duration) []byte {
	t.Helper()
	payload, err := jcs.Marshal(policy.TerminalKeyDoc{
		Type: policy.TypeTerminalKey, UserID: userID, MachineID: machine,
		PublicKey: policy.EncodeBase64URL(k.pin.Public), KeyID: k.pin.ID,
		NoiseKey: policy.EncodeBase64URL(k.noise), NoiseKeyID: policy.KeyIDFor(k.noise),
		Label: "終端機", Nonce: policy.EncodeBase64URL(make([]byte, 16)),
		IssuedAt: policy.NewTimestamp(issued), ExpiresAt: policy.NewTimestamp(issued.Add(lifetime)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// terminalFixture is an owner whose CLI root is pinned by this machine's policy (SSH on), with a Passkey
// that the root linked at chain position 1.
type terminalFixture struct {
	st      *Store
	owner   signer
	passkey softPasskey
	links   []policy.Envelope
	now     time.Time
}

func newTerminalFixture(t *testing.T) terminalFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	owner := newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, owner.approval(t, baseDoc(owner, 1, "", now)), now); err != nil {
		t.Fatal(err)
	}
	passkey := newSoftPasskey(t)
	rootPayload, _ := policy.DecodeBase64URL(owner.link.Payload)
	linkPayload, _ := jcs.Marshal(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: owner.userID, ChainSeq: 1, PrevHash: policy.HashBase64URL(rootPayload),
		NewKey: passkey.pin.Ref("passkey"), Label: "passkey",
	})
	linkSig, err := policy.SignEd25519(owner.pin, owner.priv, linkPayload)
	if err != nil {
		t.Fatal(err)
	}
	return terminalFixture{
		st: st, owner: owner, passkey: passkey, now: now,
		links: []policy.Envelope{owner.link, policy.NewEnvelope(linkPayload, linkSig)},
	}
}

// byPasskey is the v2 proof of a terminal key the fixture's Passkey signed at issued.
func (f terminalFixture) byPasskey(t *testing.T, k browserKey, machine string, issued time.Time) policy.RequesterProof {
	t.Helper()
	payload := k.doc(t, f.owner.userID, machine, issued, 8*time.Hour)
	env := policy.NewEnvelope(payload, f.passkey.sign(t, payload))
	return policy.RequesterProof{Links: f.links, Terminal: &env}
}

// bySession is the v2 proof of a terminal key that session signed, with its delegation from the Passkey issued
// a minute before the key.
func (f terminalFixture) bySession(t *testing.T, k browserKey, session softSessionKey, issued time.Time) policy.RequesterProof {
	t.Helper()
	delegation := session.delegation(t, f.passkey, issued.Add(-time.Minute), time.Hour)
	payload := k.doc(t, f.owner.userID, machineID, issued, 8*time.Hour)
	env := policy.NewEnvelope(payload, session.sign(t, payload))
	return policy.RequesterProof{Links: f.links, Delegation: &delegation, Terminal: &env}
}

func (f terminalFixture) revoke(t *testing.T, keyID string) {
	t.Helper()
	if err := f.st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: f.owner.userID, KeyID: keyID}}); err != nil {
		t.Fatal(err)
	}
}

func TestTerminalRequesterSignedByPasskey(t *testing.T) {
	f := newTerminalFixture(t)
	k := newBrowserKey(t)
	req, key, err := f.st.VerifyTerminalRequester(f.byPasskey(t, k, machineID, f.now), k.noise, f.now)
	if err != nil {
		t.Fatalf("valid terminal key refused: %v", err)
	}
	if req.UserID != f.owner.userID || req.DeviceKeyID != k.pin.ID || req.RootKeyID != f.owner.pin.ID || !req.Owner {
		t.Fatalf("requester = %+v", req)
	}
	if key.SignerKeyID != f.passkey.pin.ID || key.DelegationKeyID != "" || key.Key.ID != k.pin.ID {
		t.Fatalf("terminal key = %+v", key)
	}
	if err := f.st.TerminalLive(f.now.Add(7*time.Hour), f.links, key); err != nil {
		t.Fatalf("an open stream must stay up until expiresAt: %v", err)
	}
	if err := f.st.TerminalLive(f.now.Add(8*time.Hour), f.links, key); err == nil {
		t.Fatal("stream allowed to stay open at expiresAt")
	}
}

func TestTerminalRequesterSignedBySessionKey(t *testing.T) {
	f := newTerminalFixture(t)
	k, session := newBrowserKey(t), newSoftSessionKey(t)
	req, key, err := f.st.VerifyTerminalRequester(f.bySession(t, k, session, f.now), k.noise, f.now)
	if err != nil {
		t.Fatalf("session-signed terminal key refused: %v", err)
	}
	if req.DeviceKeyID != k.pin.ID || req.RootKeyID != f.owner.pin.ID || key.SignerKeyID != session.pin.ID || key.DelegationKeyID != f.passkey.pin.ID {
		t.Fatalf("requester %+v, key %+v", req, key)
	}
	// The delegation (one hour) expires long before the key: the open stream stays up (12.8, "Delegation expiry").
	if err := f.st.TerminalLive(f.now.Add(3*time.Hour), f.links, key); err != nil {
		t.Fatalf("delegation expiry closed the stream: %v", err)
	}
	// Without its delegation, the session key's signature proves nothing.
	proof := f.bySession(t, k, session, f.now)
	proof.Delegation = nil
	if _, _, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now); err == nil {
		t.Fatal("session-key signature accepted without its delegation")
	}
}

// A web-only account's chain is only an implicit Passkey root (12.3.4): the terminal key, or its delegation,
// signed by that Passkey trusts it. The root is then the requester's chain root.
func TestTerminalRequesterOnImplicitPasskeyRoot(t *testing.T) {
	f := newTerminalFixture(t)
	const user = "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60"
	passkey := newSoftPasskey(t)
	root, err := policy.PasskeyRootDescriptor(user, []byte("credential"), passkey.cose)
	if err != nil {
		t.Fatal(err)
	}
	web := terminalFixture{st: f.st, owner: signer{userID: user}, passkey: passkey, links: []policy.Envelope{root}, now: f.now}

	k := newBrowserKey(t)
	req, _, err := f.st.VerifyTerminalRequester(web.byPasskey(t, k, machineID, f.now), k.noise, f.now)
	if err != nil {
		t.Fatalf("terminal key signed by the implicit root refused: %v", err)
	}
	if req.UserID != user || req.RootKeyID != passkey.pin.ID || req.Owner {
		t.Fatalf("requester = %+v", req)
	}

	session := newSoftSessionKey(t)
	req, _, err = f.st.VerifyTerminalRequester(web.bySession(t, k, session, f.now), k.noise, f.now)
	if err != nil || req.RootKeyID != passkey.pin.ID {
		t.Fatalf("terminal key under the implicit root's delegation: %+v %v", req, err)
	}

	// Another Passkey cannot stand in for the root.
	stranger := terminalFixture{st: f.st, owner: signer{userID: user}, passkey: newSoftPasskey(t), links: []policy.Envelope{root}, now: f.now}
	if _, _, err := f.st.VerifyTerminalRequester(stranger.byPasskey(t, k, machineID, f.now), k.noise, f.now); err == nil {
		t.Fatal("another Passkey was trusted as the implicit root")
	}
}

func TestTerminalRequesterRefusals(t *testing.T) {
	f := newTerminalFixture(t)
	k := newBrowserKey(t)
	other := newBrowserKey(t)
	cases := map[string]struct {
		proof policy.RequesterProof
		noise []byte
	}{
		"another machine":           {f.byPasskey(t, k, "99999999-2222-4333-8444-555555555555", f.now), k.noise},
		"open window closed":        {f.byPasskey(t, k, machineID, f.now.Add(-11*time.Minute)), k.noise},
		"noise key mismatch":        {f.byPasskey(t, k, machineID, f.now), other.noise},
		"expired":                   {f.byPasskey(t, k, machineID, f.now.Add(-9*time.Hour)), k.noise},
		"v1 proof without terminal": {policy.RequesterProof{Links: f.links}, k.noise},
	}
	for name, c := range cases {
		_, _, err := f.st.VerifyTerminalRequester(c.proof, c.noise, f.now)
		t.Logf("%s: %v", name, err)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A terminal key signed by the CLI root (not a Passkey) is refused.
	payload := k.doc(t, f.owner.userID, machineID, f.now, 8*time.Hour)
	sig, _ := policy.SignEd25519(f.owner.pin, f.owner.priv, payload)
	env := policy.NewEnvelope(payload, sig)
	if _, _, err := f.st.VerifyTerminalRequester(policy.RequesterProof{Links: f.links, Terminal: &env}, k.noise, f.now); err == nil {
		t.Error("terminal key signed by a CLI key accepted")
	}
}

// Revoking the terminal key, its signer or the Passkey behind its session key refuses new streams and ends open
// ones (TerminalLive, which Recheck asks).
func TestTerminalRequesterRevocations(t *testing.T) {
	for _, which := range []string{"terminal", "signer", "delegation"} {
		t.Run(which, func(t *testing.T) {
			f := newTerminalFixture(t)
			k, session := newBrowserKey(t), newSoftSessionKey(t)
			proof := f.bySession(t, k, session, f.now)
			_, key, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now)
			if err != nil {
				t.Fatal(err)
			}
			id := map[string]string{"terminal": k.pin.ID, "signer": session.pin.ID, "delegation": f.passkey.pin.ID}[which]
			f.revoke(t, id)
			if _, _, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now); err == nil {
				t.Fatal("new stream allowed after the revocation")
			}
			if err := f.st.TerminalLive(f.now, f.links, key); err == nil {
				t.Fatal("open stream kept after the revocation")
			}
		})
	}
	// A Passkey-signed key: revoking that Passkey ends it too.
	f := newTerminalFixture(t)
	k := newBrowserKey(t)
	proof := f.byPasskey(t, k, machineID, f.now)
	if _, _, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now); err != nil {
		t.Fatal(err)
	}
	f.revoke(t, f.passkey.pin.ID)
	if _, _, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now); err == nil {
		t.Fatal("terminal key of a revoked Passkey accepted")
	}
}

// On a lab machine a pinned signer is owner only while an administrator (12.7), for terminals as for devices.
func TestTerminalRequesterLabOwnerFollowsAdmin(t *testing.T) {
	f := newTerminalFixture(t)
	doc := baseDoc(f.owner, 2, headOf(t, mustEnvelope(t, f.st)), f.now)
	doc.Kind = KindLabMachine
	// Turning a personal machine into a lab one changes its authority: it must be declared (PROTOCOL.md 12.1b).
	doc.AuthorityChange = &policy.AuthorityChange{To: policy.Authority{Type: "lab", UserID: f.owner.userID}}
	if _, err := f.st.Accept(f.owner.envelope(t, doc), f.now); err != nil {
		t.Fatal(err)
	}
	k := newBrowserKey(t)
	proof := f.byPasskey(t, k, machineID, f.now)
	f.st.SetDirectory(fakeDirectory{ok: true, passkeys: []string{f.owner.pin.ID}})
	if req, _, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now); err != nil || req.Owner {
		t.Fatalf("non-admin signer on a lab machine: %+v %v", req, err)
	}
	f.st.SetDirectory(fakeDirectory{ok: true, admin: true, passkeys: []string{f.owner.pin.ID}})
	if req, _, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now); err != nil || !req.Owner || !req.Admin {
		t.Fatalf("admin signer on a lab machine: %+v %v", req, err)
	}
}

// mustEnvelope returns the stored policy envelope.
func mustEnvelope(t *testing.T, st *Store) []byte {
	t.Helper()
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.env
}
