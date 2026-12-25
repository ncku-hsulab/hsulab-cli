package policystore

import (
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// PROTOCOL.md 12.34, rule 4: the root names the chain and need not stay live. These tests revoke it at the end of the
// chain, where its links count, and on another chain, where they do not.

func revokeRoot(t *testing.T, st *Store, root string, links []policy.Envelope, head string) {
	t.Helper()
	if head == "" {
		var err error
		if head, err = policy.LinkHeadHash(links[len(links)-1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{KeyID: root, RevokedAtChainSeq: uint64(len(links)), RevokedAtHeadHash: head}}); err != nil {
		t.Fatal(err)
	}
}

var otherHead = policy.HashBase64URL([]byte("another chain"))

func TestRevokedRootKeepsLiveDevice(t *testing.T) {
	f := newProofFixture(t)
	revokeRoot(t, f.st, f.owner.pin.ID, f.proof, "")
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
	revokeRoot(t, f.st, f.owner.pin.ID, f.proof, otherHead)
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
	revokeRoot(t, f.st, f.owner.pin.ID, f.links, "")
	req, key, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now)
	if err != nil || !req.Owner {
		t.Fatal("a terminal of a live Passkey was refused", err)
	}
	if f.st.TerminalKeyLive(f.now, key) != nil || f.st.ReplayChain(proof.Links) != nil {
		t.Fatal("the open terminal ended")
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
	if err != nil || f.st.ReplayChain(proof.Links) != nil {
		t.Fatal(err)
	}
	revokeRoot(t, f.st, passkey.pin.ID, f.links, otherHead)
	if _, _, err := f.st.VerifyTerminalRequester(proof, k.noise, f.now); err == nil || f.st.TerminalKeyLive(f.now, key) == nil {
		t.Fatal("a revoked Passkey keeps its terminal")
	}
}

func TestRevokedRootKeepsAdministrator(t *testing.T) {
	f := newTerminalFixture(t)
	f.st.SetDirectory(fakeDirectory{ok: true, admin: true, passkeys: []string{f.owner.pin.ID}})
	revokeRoot(t, f.st, f.owner.pin.ID, f.links, "")
	if !f.st.IsAdmin(f.owner.userID, f.owner.pin.ID) || f.st.IsAdmin(f.owner.userID, f.passkey.pin.ID) {
		t.Fatal("the administrator is not named by their chain root")
	}
}

// PROTOCOL.md 12.35: a chain with a link by Portal verifies with the member keys of the verifier, and with no others.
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
