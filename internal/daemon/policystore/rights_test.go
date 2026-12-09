package policystore

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// targetDirectory is a directory with an administrator set and each user's signing Passkeys. fresh false models a
// missing or stale snapshot.
type targetDirectory struct {
	fresh    bool
	admins   []string
	passkeys map[string][]string
}

func (d targetDirectory) Member(string) ([]string, bool) { return nil, d.fresh }

func (d targetDirectory) PasskeyBound(id, root string) bool {
	return d.fresh && slices.Contains(d.passkeys[id], root)
}

func (d targetDirectory) PasskeyKeyIDs(id string) ([]string, bool) { return d.passkeys[id], d.fresh }

// IsAdmin: a listed administrator through one of its signing Passkeys.
func (d targetDirectory) IsAdmin(id, root string) bool {
	return slices.Contains(d.admins, id) && d.PasskeyBound(id, root)
}

func (d targetDirectory) AdminChains() ([]policy.SignerChain, time.Time, bool) {
	var out []policy.SignerChain
	for _, id := range d.admins {
		for _, root := range d.passkeys[id] {
			out = append(out, policy.SignerChain{UserID: id, RootKeyID: root})
		}
	}
	return out, time.Now().Add(time.Hour), d.fresh
}

func (d targetDirectory) ChainRootCurrent(string, string) bool { return d.fresh }
func (targetDirectory) ChainRootReplaced(string, string) bool  { return false }
func (targetDirectory) UserDisabled(string) bool               { return false }
func (d targetDirectory) FreshUntil() (time.Time, bool)        { return time.Now().Add(time.Hour), d.fresh }
func (targetDirectory) Username(string) (string, bool)         { return "", false }

// adminStore is a machine whose owner is the signer, with administrator tunnels allowed. It returns the store
// and the signer's proof as the owner's root link.
func adminStore(t *testing.T, owner signer, now time.Time) *Store {
	t.Helper()
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	v1 := owner.approval(t, baseDoc(owner, 1, "", now))
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, now); err != nil {
		t.Fatal(err)
	}
	doc2 := baseDoc(owner, 2, headOf(t, v1), now)
	doc2.AdminsAllowed.Tunnel = true
	if _, err := st.Accept(owner.envelope(t, doc2), now); err != nil {
		t.Fatal(err)
	}
	return st
}

// A chain that names an administrator's user ID with a root that is not one of that user's Passkeys gets no
// administrator status, so it cannot use the admin pseudo-grant (PROTOCOL.md 12.7, trust anchor for roles).
func TestSelfRootedChainClaimingAdminGetsNoRights(t *testing.T) {
	now := time.Now().UTC()
	admin := newSigner(t)
	st := adminStore(t, admin, now)
	noise := make([]byte, 32)
	st.SetDirectory(targetDirectory{
		fresh: true, admins: []string{admin.userID}, passkeys: map[string][]string{admin.userID: {admin.pin.ID}},
	})
	target := Target{Service: "db", Port: 5432, GrantID: GrantAdmin}

	real, err := st.VerifyRequester([]policy.Envelope{admin.link}, noise)
	if err != nil {
		t.Fatal(err)
	}
	if !real.Admin {
		t.Fatalf("the administrator's own chain is not admin: %+v", real)
	}
	if d := st.Authorize(now, real, KindForward, target); !d.Allowed {
		t.Fatalf("administrator refused the admin tunnel: %s", d.Reason)
	}

	// The attacker's chain is self-rooted and names the administrator's user ID.
	forged := signerAs(t, admin.userID)
	req, err := st.VerifyRequester([]policy.Envelope{forged.link}, noise)
	if err != nil {
		t.Fatal(err)
	}
	if req.UserID != admin.userID || req.RootKeyID == admin.pin.ID {
		t.Fatalf("forged chain did not claim the admin ID with its own root: %+v", req)
	}
	if req.Admin || len(req.Roles) != 0 || req.Owner {
		t.Fatalf("self-rooted chain claiming an admin got rights: %+v", req)
	}
	if d := st.Authorize(now, req, KindForward, target); d.Allowed {
		t.Fatal("self-rooted chain reached the admin tunnel")
	}
}

// An open stream loses administrator rights when Portal demotes the administrator: Refresh recomputes them from the
// proven identity, and a stale or missing snapshot removes them too (fail closed).
func TestRefreshDropsDemotedAdmin(t *testing.T) {
	now := time.Now().UTC()
	admin := newSigner(t)
	st := adminStore(t, admin, now)
	noise := make([]byte, 32)
	passkeys := map[string][]string{admin.userID: {admin.pin.ID}}
	target := Target{Service: "db", Port: 5432, GrantID: GrantAdmin}

	st.SetDirectory(targetDirectory{fresh: true, admins: []string{admin.userID}, passkeys: passkeys})
	open, err := st.VerifyRequester([]policy.Envelope{admin.link}, noise)
	if err != nil {
		t.Fatal(err)
	}
	if d := st.Authorize(now, open, KindForward, target); !d.Allowed {
		t.Fatalf("admin refused before demotion: %s", d.Reason)
	}

	st.SetDirectory(targetDirectory{fresh: true, passkeys: passkeys})
	if fresh := st.Refresh(open); fresh.Admin {
		t.Fatalf("demoted administrator kept admin status: %+v", fresh)
	} else if d := st.Authorize(now, fresh, KindForward, target); d.Allowed {
		t.Fatal("demoted administrator still reaches the admin tunnel")
	}

	st.SetDirectory(targetDirectory{fresh: true, admins: []string{admin.userID}, passkeys: passkeys})
	if !st.Refresh(open).Admin {
		t.Fatal("re-promoted administrator is not admin again")
	}

	st.SetDirectory(targetDirectory{fresh: false, admins: []string{admin.userID}, passkeys: passkeys})
	if st.Refresh(open).Admin {
		t.Fatal("administrator kept admin status without a fresh snapshot")
	}
}

// A non-local-owner genesis is anchored to the directory: a signer must be a Passkey of its owner. Without a fresh
// snapshot it is refused with ErrTargetDirectoryStale; with one that does not anchor it, ErrTargetUnanchored.
func TestVerifyTargetNeedsAnchoredSigner(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	noise := make([]byte, 32)
	noise[5] = 3
	doc := baseDoc(owner, 1, "", now)
	doc.NoiseKeyID = policy.KeyIDFor(noise)
	genesis := owner.approvalWith(t, doc, make([]byte, 32), noise)

	st.SetDirectory(nil) // no directory at all (openStore installs an all-ACTIVE one)
	if err := st.VerifyTarget(machineID, genesis, noise); !errors.Is(err, ErrTargetDirectoryStale) {
		t.Fatalf("no directory: %v, want ErrTargetDirectoryStale", err)
	}
	stale := targetDirectory{fresh: false, passkeys: map[string][]string{owner.userID: {owner.pin.ID}}}
	st.SetDirectory(stale)
	if err := st.VerifyTarget(machineID, genesis, noise); !errors.Is(err, ErrTargetDirectoryStale) {
		t.Fatalf("stale directory: %v, want ErrTargetDirectoryStale", err)
	}
	st.SetDirectory(targetDirectory{fresh: true, passkeys: map[string][]string{owner.userID: {"sha256:someone-else"}}})
	if err := st.VerifyTarget(machineID, genesis, noise); !errors.Is(err, ErrTargetUnanchored) {
		t.Fatalf("signer not the owner's Passkey: %v, want ErrTargetUnanchored", err)
	}
	st.SetDirectory(targetDirectory{fresh: true, passkeys: map[string][]string{owner.userID: {owner.pin.ID}}})
	if err := st.VerifyTarget(machineID, genesis, noise); err != nil {
		t.Fatalf("anchored genesis refused: %v", err)
	}
}

// A lab machine's genesis is signed by its enroller and pins the administrators' chains as signers. It is anchored
// by a current administrator's Passkey, not by a former one. The same signer set on a personal machine is not
// anchored by the administrator at all.
func TestVerifyTargetLabGenesisAnchoredByAdministrator(t *testing.T) {
	now := time.Now().UTC()
	enroller := newSigner(t)
	admin := newSigner(t)
	st := openStore(t, filepath.Join(t.TempDir(), "p.json"), nil)
	noise := make([]byte, 32)
	noise[5] = 4
	doc := baseDoc(enroller, 1, "", now)
	doc.Kind = KindLabMachine
	doc.Signers = []policy.SignerChain{enroller.chain(), admin.chain()}
	doc.NoiseKeyID = policy.KeyIDFor(noise)
	genesis := enroller.approvalWith(t, doc, make([]byte, 32), noise)
	passkeys := map[string][]string{admin.userID: {admin.pin.ID}}

	st.SetDirectory(targetDirectory{fresh: true, admins: []string{"cccccccc-2222-4222-8222-222222222222"}, passkeys: passkeys})
	if err := st.VerifyTarget(machineID, genesis, noise); !errors.Is(err, ErrTargetUnanchored) {
		t.Fatalf("former administrator anchored a lab genesis: %v", err)
	}
	st.SetDirectory(targetDirectory{fresh: false, admins: []string{admin.userID}, passkeys: passkeys})
	if err := st.VerifyTarget(machineID, genesis, noise); !errors.Is(err, ErrTargetDirectoryStale) {
		t.Fatalf("stale directory for a lab genesis: %v, want ErrTargetDirectoryStale", err)
	}
	st.SetDirectory(targetDirectory{fresh: true, admins: []string{admin.userID}, passkeys: passkeys})
	if err := st.VerifyTarget(machineID, genesis, noise); err != nil {
		t.Fatalf("lab genesis anchored by a current administrator refused: %v", err)
	}

	// On a personal machine the same signer set is anchored only by its owner, so the administrator does not count.
	doc.Kind = "PERSONAL"
	personal := enroller.approvalWith(t, doc, make([]byte, 32), noise)
	if err := st.VerifyTarget(machineID, personal, noise); !errors.Is(err, ErrTargetUnanchored) {
		t.Fatalf("administrator anchored a personal machine's genesis: %v", err)
	}
}
