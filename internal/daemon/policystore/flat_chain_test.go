package policystore

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// flatApproval is an enrollment approval bundle at chain position seq, signed by the root and returned as the chain
// entry Connect stores (payload and signatures, no proof, PROTOCOL.md 12.27), with the hash of its MACHINE link.
func (s signer) flatApproval(t *testing.T, doc policy.MachinePolicy, seq uint64, prev string, machinePub []byte) (policy.Envelope, string) {
	t.Helper()
	machine, err := policy.NewEd25519Key(machinePub)
	if err != nil {
		t.Fatal(err)
	}
	link := policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: s.userID, ChainSeq: seq, PrevHash: prev,
		NewKey: machine.Ref("machine"), NoiseKey: encodeRaw(make([]byte, 32)), Label: "machine", Kind: policy.KindMachine,
	}
	payload, err := policy.NewApprovalPayload(doc, link)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(s.pin, s.priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	head, err := policy.ChainEntryHash(payload)
	if err != nil {
		t.Fatal(err)
	}
	return policy.NewEnvelope(payload, sig), head
}

// sign signs doc with the root key and attaches proof as its chain proof.
func (s signer) sign(t *testing.T, payload any, proof []policy.Envelope) []byte {
	t.Helper()
	raw, err := jcs.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := policy.SignEd25519(s.pin, s.priv, raw)
	if err != nil {
		t.Fatal(err)
	}
	env := policy.NewEnvelope(raw, sig)
	env.Chains = []policy.ChainProof{{Links: proof}}
	data, err := env.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestFlatChainAfterManyMachines (perf 2026-12-09): hsulabd accepts the proofs Connect and the CLI now send. The owner
// enrolled 40 machines before this one; every chain entry is flat. The approval carries the whole flat chain; a later
// version carries only the root link (the signer's prefix), or the whole chain.
func TestFlatChainAfterManyMachines(t *testing.T) {
	now := time.Now().UTC()
	owner := newSigner(t)
	rootPayload, err := policy.DecodeBase64URL(owner.link.Payload)
	if err != nil {
		t.Fatal(err)
	}
	chain := []policy.Envelope{owner.link}
	head := policy.HashBase64URL(rootPayload)
	for i := range 40 {
		other := baseDoc(owner, 1, "", now)
		other.MachineID = fmt.Sprintf("22222222-2222-4222-8222-%012d", i)
		pub := make([]byte, 32)
		pub[0] = byte(i + 1)
		other.MachineKeyID = policy.KeyIDFor(pub)
		entry, h := owner.flatApproval(t, other, uint64(len(chain)), head, pub)
		chain, head = append(chain, entry), h
	}

	st := openStore(t, filepath.Join(t.TempDir(), "policy.json"), nil)
	genesis := baseDoc(owner, 1, "", now)
	bundle, _ := owner.flatApproval(t, genesis, uint64(len(chain)), head, make([]byte, 32))
	bundle.Chains = []policy.ChainProof{{Links: chain}}
	v1, err := bundle.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InstallGenesis([]policy.SignerChain{owner.chain()}, v1, now); err != nil {
		t.Fatalf("genesis after 40 flat MACHINE entries: %v", err)
	}
	v2 := owner.sign(t, baseDoc(owner, 2, headOf(t, v1), now), chain[:1])
	if _, err := st.Accept(v2, now); err != nil {
		t.Fatalf("version 2 with the signer prefix: %v", err)
	}
	v3 := owner.sign(t, baseDoc(owner, 3, headOf(t, v2), now), chain)
	if _, err := st.Accept(v3, now); err != nil {
		t.Fatalf("version 3 with the whole flat chain: %v", err)
	}
	if len(v2) > 4096 {
		t.Fatalf("a version with the signer prefix is %d bytes", len(v2))
	}
}
