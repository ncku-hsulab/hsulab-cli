package policystore

import (
	"path/filepath"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// The one revocation rule: the lower chain length wins, and two heads at one chain length refuse the key.
func TestMergeRevocation(t *testing.T) {
	a3 := policy.RevokedKey{ChainSeq: 3, HeadHash: "aaa"}
	b3 := policy.RevokedKey{ChainSeq: 3, HeadHash: "bbb"}
	a2 := policy.RevokedKey{ChainSeq: 2, HeadHash: "ccc"}
	a5 := policy.RevokedKey{ChainSeq: 5, HeadHash: "ddd"}
	conflict3 := policy.RevokedKey{ChainSeq: 3, HeadHash: ConflictHead}
	for name, c := range map[string]struct {
		cur  policy.RevokedKey
		held bool
		at   policy.RevokedKey
		want policy.RevokedKey
	}{
		"first position":           {at: a3, want: a3},
		"same position":            {cur: a3, held: true, at: a3, want: a3},
		"lower length wins":        {cur: a3, held: true, at: a2, want: a2},
		"higher length never wins": {cur: a3, held: true, at: a5, want: a3},
		"other head at one length": {cur: a3, held: true, at: b3, want: conflict3},
		"conflict stays":           {cur: conflict3, held: true, at: a5, want: conflict3},
		"conflict moves lower":     {cur: conflict3, held: true, at: a2, want: policy.RevokedKey{ChainSeq: 2, HeadHash: ConflictHead}},
	} {
		if got := mergeRevocation(c.cur, c.held, c.at); got != c.want {
			t.Errorf("%s: got %+v, want %+v", name, got, c.want)
		}
	}
}

// The table is the policy state's: it survives a restart, and a conflict recorded there stays.
func TestRevocationTablePersisted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	st, err := Open(path, "", "", nil, testVerifier)
	if err != nil {
		t.Fatal(err)
	}
	key := "sha256:" + "11"
	docs := []policy.KeyRevocation{
		{KeyID: key, RevokedAtChainSeq: 4, RevokedAtHeadHash: "aaa"},
		{KeyID: key, RevokedAtChainSeq: 4, RevokedAtHeadHash: "bbb"},
	}
	if err := st.ApplyDeviceKeyRevocations(docs); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, "", "", nil, testVerifier)
	if err != nil {
		t.Fatal(err)
	}
	want := policy.RevokedKey{ChainSeq: 4, HeadHash: ConflictHead}
	if got := reopened.RevokedKeys()[key]; got != want {
		t.Fatalf("after restart %+v, want %+v", got, want)
	}
	if got := reopened.RevokedDeviceKeys(); len(got) != 1 || got[0] != key {
		t.Fatalf("revoked device keys %v", got)
	}
}

// A state file written by v0.1.27 and earlier (key IDs in revokedDeviceKeys, positions in revokedDeviceKeySeq, a bare
// chain length before protocol v0.2.0) opens with every revocation at the position the old daemon held. v0.1.28
// refused these files and the daemon did not start.
func TestRevocationTableFromOldLayout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	old := `{"version":1,"machineId":"","machineKeyId":"","ownerUserId":"","policyVersion":0,"headHash":"",
		"signers":null,"prevSigners":null,"revokedGrants":null,
		"revokedDeviceKeys":["sha256:aa","sha256:bb","sha256:cc"],
		"revokedDeviceKeySeq":{"sha256:aa":{"revokedAtChainSeq":4,"revokedAtHeadHash":"aaa"},"sha256:bb":7},
		"disabledUsers":null,"removed":false,"revocationSeq":12}`
	writeFile(t, path, []byte(old))
	st, err := Open(path, "", "", nil, testVerifier)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]policy.RevokedKey{
		"sha256:aa": {ChainSeq: 4, HeadHash: "aaa"},
		"sha256:bb": {ChainSeq: 7},
		"sha256:cc": {},
	}
	got := st.RevokedKeys()
	if len(got) != len(want) {
		t.Fatalf("revoked keys %+v, want %+v", got, want)
	}
	for id, at := range want {
		if got[id] != at {
			t.Errorf("%s at %+v, want %+v", id, got[id], at)
		}
	}
	// The current layout is what the next save writes, and it opens as is.
	if err := st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{KeyID: "sha256:dd", RevokedAtChainSeq: 2, RevokedAtHeadHash: "ddd"}}); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, "", "", nil, testVerifier)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(reopened.RevokedKeys()); n != 4 {
		t.Fatalf("after save %d revoked keys, want 4", n)
	}
}
