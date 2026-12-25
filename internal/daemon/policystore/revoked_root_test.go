package policystore

import (
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// PROTOCOL.md 12.35, rule 4: the root names the chain and need not stay live. These tests revoke it at the end of the
// chain, where its links count, and on another chain, where they do not.

func revokeRoot(t *testing.T, st *Store, user, root string, links []policy.Envelope, head string) {
	t.Helper()
	if head == "" {
		var err error
		if head, err = policy.LinkHeadHash(links[len(links)-1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: user, KeyID: root, RevokedAtChainSeq: uint64(len(links)), RevokedAtHeadHash: head}}); err != nil {
		t.Fatal(err)
	}
}

var otherHead = policy.HashBase64URL([]byte("another chain"))

func TestRevokedRootKeepsLiveDevice(t *testing.T) {
	f := newProofFixture(t)
	revokeRoot(t, f.st, f.owner.userID, f.owner.pin.ID, f.proof, "")
	req, err := f.st.VerifyRequester(f.proof, f.noise)
	if err != nil || !req.Owner {
		t.Fatal("a live device of the chain was refused", err)
	}
	target := Target{Service: "db", Port: 5432, GrantID: g1ID}
	if d := f.st.Authorize(f.now, req, KindForward, target); !d.Allowed {
		t.Fatal(d.Reason)
	}
	if err := f.st.ReplayChain(f.proof); err != nil {
		t.Fatal("the open tunnel ended", err)
	}
	req.DeviceKeyID = f.owner.pin.ID
	if d := f.st.Authorize(f.now, req, KindForward, target); d.Allowed {
		t.Fatal("the revoked root itself still asks")
	}
}

func TestRevokedRootFork(t *testing.T) {
	f := newProofFixture(t)
	revokeRoot(t, f.st, f.owner.userID, f.owner.pin.ID, f.proof, otherHead)
	if _, err := f.st.VerifyRequester(f.proof, f.noise); policy.CodeOf(err) != policy.CodeRevokedSignerFork {
		t.Fatal(err)
	}
	if err := f.st.ReplayChain(f.proof); policy.CodeOf(err) != policy.CodeRevokedSignerFork {
		t.Fatal(err)
	}
}

func TestRevokedRootKeepsLiveTerminal(t *testing.T) {
	f := newTerminalFixture(t)
	k := newBrowserKey(t)
	proof := f.byPasskey(t, k, machineID, f.now)
	revokeRoot(t, f.st, f.owner.userID, f.owner.pin.ID, f.links, "")
	req, key, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now)
	if err != nil || !req.Owner {
		t.Fatal("a terminal of a live Passkey was refused", err)
	}
	if f.st.TerminalLive(f.now, proof.Links, key) != nil {
		t.Fatal("the open terminal ended")
	}
}

// An open terminal also ends when the chain that proved it is not the one its root was revoked in.
func TestRevokedRootForkEndsTerminal(t *testing.T) {
	f := newTerminalFixture(t)
	k := newBrowserKey(t)
	proof := f.byPasskey(t, k, machineID, f.now)
	_, key, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now)
	if err != nil {
		t.Fatal(err)
	}
	revokeRoot(t, f.st, f.owner.userID, f.owner.pin.ID, f.links, otherHead)
	if err := f.st.TerminalLive(f.now, proof.Links, key); policy.CodeOf(err) != policy.CodeRevokedSignerFork {
		t.Fatal(err)
	}
}

// Only a browser terminal may come from a chain that is just a Passkey root: no device is proven by it.
func TestImplicitRootProvesNoDevice(t *testing.T) {
	f := newTerminalFixture(t)
	root, err := policy.PasskeyRootDescriptor(f.owner.userID, []byte("credential"), newSoftPasskey(t).cose)
	if err != nil {
		t.Fatal(err)
	}
	// The root link carries no Noise key, so an empty one would match it.
	if req, err := f.st.VerifyRequester([]policy.Envelope{root}, nil); err == nil {
		t.Fatal("a Passkey root was accepted as a device", req)
	}
}

// A web-only account's root is also the key that signs, so its revocation ends the terminal.
func TestRevokedImplicitRootEndsTerminal(t *testing.T) {
	f := newTerminalFixture(t)
	passkey := newSoftPasskey(t)
	root, err := policy.PasskeyRootDescriptor(f.owner.userID, []byte("credential"), passkey.cose)
	if err != nil {
		t.Fatal(err)
	}
	f.passkey, f.links = passkey, []policy.Envelope{root}
	k := newBrowserKey(t)
	proof := f.byPasskey(t, k, machineID, f.now)
	_, key, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now)
	if err != nil || f.st.TerminalLive(f.now, proof.Links, key) != nil {
		t.Fatal(err)
	}
	revokeRoot(t, f.st, f.owner.userID, passkey.pin.ID, f.links, otherHead)
	if _, _, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now); err == nil || f.st.TerminalLive(f.now, proof.Links, key) == nil {
		t.Fatal("a revoked Passkey keeps its terminal")
	}
}

func TestRevokedRootKeepsAdministrator(t *testing.T) {
	f := newTerminalFixture(t)
	f.st.SetDirectory(fakeDirectory{ok: true, admin: true, passkeys: []string{f.owner.pin.ID}})
	revokeRoot(t, f.st, f.owner.userID, f.owner.pin.ID, f.links, "")
	if !f.st.IsAdmin(f.owner.userID, f.owner.pin.ID) || f.st.IsAdmin(f.owner.userID, f.passkey.pin.ID) {
		t.Fatal("the administrator is not named by their chain root")
	}
}

// PROTOCOL.md 12.36: Portal's link may follow a web-only account's root, which still names the chain.
func TestPortalLinkFollowsImplicitRoot(t *testing.T) {
	f := newTerminalFixture(t)
	portal, first, added := newSigner(t), newSoftPasskey(t), newSoftPasskey(t)
	f.st.verifier.MemberKey = trustMember(portal)
	root, err := policy.PasskeyRootDescriptor(f.owner.userID, []byte("credential"), first.cose)
	if err != nil {
		t.Fatal(err)
	}
	f.passkey = added
	f.links = []policy.Envelope{root, portalLink(t, portal, f.owner.userID, []policy.Envelope{root}, added.pin)}
	k := newBrowserKey(t)
	req, _, err := f.st.VerifyTerminalRequester(f.byPasskey(t, k, machineID, f.now), k.noise, f.now)
	if err != nil || req.RootKeyID != first.pin.ID {
		t.Fatal(req, err)
	}
	if req.Owner {
		t.Fatal("a root that the policy does not pin became the owner")
	}
}

// PROTOCOL.md 12.36: a chain with a link by Portal verifies with the member keys of the verifier, and with no others.
func TestPortalLinkNeedsMemberKey(t *testing.T) {
	f := newTerminalFixture(t)
	portal, passkey := newSigner(t), newSoftPasskey(t)
	f.links = append(f.links, portalLink(t, portal, f.owner.userID, f.links, passkey.pin))
	f.passkey = passkey
	k := newBrowserKey(t)
	proof := f.byPasskey(t, k, machineID, f.now)
	open := func() error {
		_, _, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now)
		return err
	}
	if policy.CodeOf(open()) != policy.CodeSignerNotInPreviousSet {
		t.Fatal("a link by an unknown key was accepted", open())
	}
	f.st.verifier.MemberKey = trustMember(portal)
	if err := open(); err != nil {
		t.Fatal(err)
	}
	// Its position rule is the same as for any other member.
	f.revoke(t, passkey.pin.ID)
	if open() == nil {
		t.Fatal("a revoked Passkey that Portal added still opens a terminal")
	}
}
