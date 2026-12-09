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
