package policystore

import (
	"path/filepath"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// The device-access self path is checked against the current and the previous policy signers, so a signer a policy
// change has just dropped still pins its chain.
func TestPinnedSignersUnionCurrentAndPrevious(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "policy.json"), "", "", nil, policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}})
	if err != nil {
		t.Fatal(err)
	}
	current := policy.SignerChain{UserID: "5a9e2b41-0c7d-4f3e-8b65-1d2c3e4f5a60", RootKeyID: "sha256:c8885be2ad16273930b833aa712a195aeef4c6a2f1cac6d5d45936398dfe847c"}
	previous := policy.SignerChain{UserID: "9c3d7e10-6b2a-4d8f-a4c1-2e3f4a5b6c70", RootKeyID: "sha256:b75f49a218a90be76faeaf8d67aacdba8360e1d592b3b48aee6811672004969d"}
	st.state.Signers = []policy.SignerChain{current}
	st.prev = []policy.SignerChain{previous, current}

	got := st.PinnedSigners()
	if len(got) != 2 || got[0] != current || got[1] != previous {
		t.Fatalf("pinned signers = %+v, want the current then the previous signer, once each", got)
	}
}
