package policystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// A local reset-lock version signed by the machine's own key is accepted once the key is pinned, replaces
// the signers, and still verifies after a restart (PROTOCOL 12.1a, I4).
func TestLocalResetLockAcceptedAndSurvivesRestart(t *testing.T) {
	now := time.Now().UTC()
	machinePub, machinePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mkeyID := policy.KeyIDFor(machinePub)
	owner := newSigner(t)
	path := filepath.Join(t.TempDir(), "policy.json")

	st, err := Open(path, machineID, mkeyID, nil, testVerifier)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PinMachineKey(machinePub); err != nil {
		t.Fatal(err)
	}
	genesis := baseDoc(owner, 1, "", now)
	genesis.MachineKeyID = mkeyID
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, owner.approvalWith(t, genesis, machinePub, make([]byte, 32)), now); err != nil {
		t.Fatalf("genesis: %v", err)
	}

	newOwner := newSigner(t)
	reset, err := st.ResetLockEnvelope([]policy.SignerChain{newOwner.chain()}, machinePriv, now)
	if err != nil {
		t.Fatalf("reset-lock sign: %v", err)
	}
	if _, err := st.Accept(reset, now); err != nil {
		t.Fatalf("local reset refused: %v", err)
	}
	if v, _ := st.Version(); v != 2 {
		t.Fatalf("version %d after the reset, want 2", v)
	}

	again, err := Open(path, machineID, mkeyID, nil, testVerifier)
	if err != nil {
		t.Fatalf("reopen after a local reset: %v", err)
	}
	if v, _ := again.Version(); v != 2 {
		t.Fatalf("version %d after restart, want 2", v)
	}
	if got := again.MachineState().Signers; len(got) != 1 || got[0].UserID != newOwner.userID {
		t.Fatalf("signers after restart = %+v, want the new chain", got)
	}
}

// Without the pinned machine key a machine-key-signed version is refused.
func TestLocalResetRefusedWithoutPinnedMachineKey(t *testing.T) {
	now := time.Now().UTC()
	machinePub, machinePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mkeyID := policy.KeyIDFor(machinePub)
	owner := newSigner(t)
	st, err := Open(filepath.Join(t.TempDir(), "policy.json"), machineID, mkeyID, nil, testVerifier)
	if err != nil {
		t.Fatal(err)
	}
	genesis := baseDoc(owner, 1, "", now)
	genesis.MachineKeyID = mkeyID
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, owner.approvalWith(t, genesis, machinePub, make([]byte, 32)), now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ResetLockEnvelope([]policy.SignerChain{owner.chain()}, machinePriv, now); err == nil {
		t.Fatal("reset signed before the machine key was pinned")
	}
}
