//go:build connect2

package mesh

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

const (
	termUser    = "7f000000-0000-4000-8000-000000000001"
	termMachine = "11111111-2222-4333-8444-555555555555"
)

var termVerifier = policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}

func canonicalJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := jcs.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func newP256(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := private.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return private, point
}

// terminalWorld is a machine with an open browser terminal of its owner: the chain root, a Passkey it added, a session
// key that the Passkey delegated, and the terminal key that the session key signed.
type terminalWorld struct {
	store                  *policystore.Store
	login                  terminalLogin
	root, passkey, session string
	head                   string // the chain head after both links
}

func newTerminalWorld(t *testing.T) terminalWorld {
	t.Helper()
	now := time.Now().UTC()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	byRoot := func(payload []byte) policy.Envelope {
		sig, err := policy.SignEd25519(root, private, payload)
		if err != nil {
			t.Fatal(err)
		}
		return policy.NewEnvelope(payload, sig)
	}
	empty := policy.EncodeBase64URL(make([]byte, 32))
	rootLink := canonicalJSON(t, policy.DeviceLink{Type: policy.TypeDeviceLink, UserID: termUser, NewKey: root.Ref("root"), NoiseKey: empty, Label: "root"})

	passkeyPrivate, point := newP256(t)
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:65]})
	if err != nil {
		t.Fatal(err)
	}
	passkey, err := policy.NewWebAuthnKey(cose)
	if err != nil {
		t.Fatal(err)
	}
	passkeyLink := canonicalJSON(t, policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: termUser, ChainSeq: 1, PrevHash: policy.HashBase64URL(rootLink), NewKey: passkey.Ref("passkey"), Label: "passkey",
	})
	links := []policy.Envelope{byRoot(rootLink), byRoot(passkeyLink)}

	machine, err := policy.NewEd25519Key(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	signers := []policy.SignerChain{{UserID: termUser, RootKeyID: root.ID}}
	genesis, err := policy.NewApprovalPayload(policy.MachinePolicy{
		Type: "hsulab.machine-policy/1", MachineID: termMachine, MachineKeyID: machine.ID, OwnerUserID: termUser,
		NoiseKeyID: policy.KeyIDFor(make([]byte, 32)), Version: 1, Kind: "PERSONAL", Signers: signers,
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH: policy.SSHPolicy{
			Enabled: true, PortalCert: true, SharedServer: policy.SharedServer{Groups: []string{}},
			AccountMap: []policy.AccountMap{{Grantee: policy.Grantee{Type: "user", ID: termUser, ChainRootKeyID: root.ID}, Accounts: []string{"alice"}}},
		},
		Services: []policy.Service{}, Grants: []policy.Grant{}, IssuedAt: policy.NewTimestamp(now),
	}, policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: termUser, ChainSeq: 2, PrevHash: policy.HashBase64URL(passkeyLink),
		NewKey: machine.Ref("machine"), NoiseKey: empty, Label: "machine", Kind: policy.KindMachine,
	})
	if err != nil {
		t.Fatal(err)
	}
	enrollment := byRoot(genesis)
	enrollment.Chains = []policy.ChainProof{{Links: links}}
	wire, err := enrollment.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	store, err := policystore.Open(filepath.Join(t.TempDir(), "policy.json"), "", machine.ID, nil, termVerifier)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InstallGenesis(signers, wire, now); err != nil {
		t.Fatal(err)
	}

	sessionPrivate, sessionPoint := newP256(t)
	session, err := policy.NewP256Key(sessionPoint)
	if err != nil {
		t.Fatal(err)
	}
	delegated := canonicalJSON(t, policy.SessionKeyDoc{
		Type: policy.TypeSessionKey, PublicKey: policy.EncodeBase64URL(sessionPoint), KeyID: session.ID, Label: "Safari",
		Nonce: empty, IssuedAt: policy.NewTimestamp(now.Add(-time.Minute)), ExpiresAt: policy.NewTimestamp(now.Add(time.Hour)),
	})
	delegation := policy.NewEnvelope(delegated, passkeyAssertion(t, passkeyPrivate, passkey, delegated))
	terminalPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	browser, err := noise.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	noiseKey := browser.Public
	doc := canonicalJSON(t, policy.TerminalKeyDoc{
		Type: policy.TypeTerminalKey, UserID: termUser, MachineID: termMachine, PublicKey: policy.EncodeBase64URL(terminalPub), KeyID: policy.KeyIDFor(terminalPub),
		NoiseKey: policy.EncodeBase64URL(noiseKey), NoiseKeyID: policy.KeyIDFor(noiseKey), Label: "terminal", Nonce: policy.EncodeBase64URL(make([]byte, 16)),
		IssuedAt: policy.NewTimestamp(now), ExpiresAt: policy.NewTimestamp(now.Add(8 * time.Hour)),
	})
	digest := sha256.Sum256(doc)
	r, s, err := ecdsa.Sign(rand.Reader, sessionPrivate, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	terminal := policy.NewEnvelope(doc, policy.Signature{Type: policy.KeyTypeP256, KeyID: session.ID, Signature: policy.EncodeBase64URL(raw)})

	requester, key, err := store.VerifyTerminalRequester(policy.RequesterProof{Links: links, Delegation: &delegation, Terminal: &terminal}, noiseKey, now)
	if err != nil {
		t.Fatal(err)
	}
	return terminalWorld{
		store: store, root: root.ID, passkey: passkey.ID, session: session.ID, head: policy.HashBase64URL(passkeyLink),
		login: terminalLogin{requester: requester, links: links, key: key, grant: policystore.GrantOwner, account: "alice"},
	}
}

// passkeyAssertion signs payload as a software Passkey for termVerifier's site.
func passkeyAssertion(t *testing.T, private *ecdsa.PrivateKey, pin policy.PinnedKey, payload []byte) policy.Signature {
	t.Helper()
	rp := sha256.Sum256([]byte(termVerifier.RPID))
	auth := binary.BigEndian.AppendUint32(append(rp[:], 0x05), 1)
	client, err := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": policy.HashBase64URL(payload), "origin": termVerifier.Origins[0], "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, auth...), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return policy.Signature{
		Type: policy.KeyTypeWebAuthn, KeyID: pin.ID, Signature: policy.EncodeBase64URL(sig),
		AuthenticatorData: policy.EncodeBase64URL(auth), ClientDataJSON: policy.EncodeBase64URL(client),
	}
}

// An open terminal ends when a key behind it is revoked by its member, or when its chain no longer counts.
func TestTerminalAllowedFollowsRevocations(t *testing.T) {
	now := time.Now()
	fork := policy.HashBase64URL([]byte("another chain"))
	for name, tc := range map[string]struct {
		user string
		key  func(terminalWorld) string
		head string // empty means the real one
		want bool
	}{
		"nothing revoked":            {want: true},
		"the signer":                 {user: termUser, key: func(w terminalWorld) string { return w.session }},
		"the delegating Passkey":     {user: termUser, key: func(w terminalWorld) string { return w.passkey }},
		"the terminal key":           {user: termUser, key: func(w terminalWorld) string { return w.login.key.Key.ID }},
		"the root of another fork":   {user: termUser, key: func(w terminalWorld) string { return w.root }, head: fork},
		"the root of this chain":     {user: termUser, key: func(w terminalWorld) string { return w.root }, want: true},
		"the Passkey, by a stranger": {user: "0f0e0d0c-0b0a-4908-8706-050403020100", key: func(w terminalWorld) string { return w.passkey }, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newTerminalWorld(t)
			if !terminalAllowed(w.store, termMachine, w.login, now) {
				t.Fatal("the terminal was refused before the revocation")
			}
			if tc.key != nil {
				doc := policy.KeyRevocation{UserID: tc.user, KeyID: tc.key(w), RevokedAtChainSeq: 2, RevokedAtHeadHash: w.head}
				if tc.head != "" {
					doc.RevokedAtHeadHash = tc.head
				}
				if err := w.store.ApplyDeviceKeyRevocations([]policy.KeyRevocation{doc}); err != nil {
					t.Fatal(err)
				}
			}
			if got := terminalAllowed(w.store, termMachine, w.login, now); got != tc.want {
				t.Fatalf("allowed %v, want %v", got, tc.want)
			}
		})
	}
	w := newTerminalWorld(t)
	other := w.login
	other.account = "root"
	if terminalAllowed(w.store, termMachine, other, now) || terminalAllowed(w.store, "another", w.login, now) {
		t.Fatal("a terminal for another account or machine was allowed")
	}
}

// An owner's connection over the Mesh ends when its member revokes one of the keys it was opened with.
func TestOwnerLoginsFollowRevocations(t *testing.T) {
	now := time.Now()
	const stranger = "0f0e0d0c-0b0a-4908-8706-050403020100"
	for name, tc := range map[string]struct {
		user string
		want int
	}{"by the owner": {termUser, 0}, "by a stranger": {stranger, 1}} {
		t.Run(name, func(t *testing.T) {
			w := newTerminalWorld(t)
			p := authz.Peer{Kind: "machine", User: termUser, Owner: termUser, ChainRootKeyID: w.root}
			logins := func() []string {
				return ownerLogins(w.store, termMachine, p, []string{w.root, w.passkey}, []string{"alice", "root"}, now)
			}
			if got := logins(); len(got) != 1 || got[0] != "alice" {
				t.Fatal("before the revocation", got)
			}
			if err := w.store.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: tc.user, KeyID: w.passkey, RevokedAtChainSeq: 2, RevokedAtHeadHash: w.head}}); err != nil {
				t.Fatal(err)
			}
			if got := logins(); len(got) != tc.want {
				t.Fatal("after the revocation", got)
			}
		})
	}
}
