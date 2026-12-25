package policystore

import (
	"path/filepath"
	"reflect"
	"strings"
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
		{UserID: "u1", KeyID: key, RevokedAtChainSeq: 4, RevokedAtHeadHash: "aaa"},
		{UserID: "u1", KeyID: key, RevokedAtChainSeq: 4, RevokedAtHeadHash: "bbb"},
		{UserID: "u2", KeyID: key, RevokedAtChainSeq: 3, RevokedAtHeadHash: "ccc"},
	}
	if err := st.ApplyDeviceKeyRevocations(docs); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, "", "", nil, testVerifier)
	if err != nil {
		t.Fatal(err)
	}
	want := policy.Revocations{"u1": {key: {ChainSeq: 4, HeadHash: ConflictHead}}, "u2": {key: {ChainSeq: 3, HeadHash: "ccc"}}}
	if got := reopened.RevokedKeys(); !reflect.DeepEqual(got, want) {
		t.Fatalf("after restart %+v, want %+v", got, want)
	}
}

// The revocations of a state file of v0.1.42 and earlier name no member, so they are not read (PROTOCOL.md 12.35 rule 9).
// The file opens with everything else it holds, and the next save drops them.
func TestOldRevocationTableIsNotRead(t *testing.T) {
	for name, table := range map[string]string{
		"v0.1.42": `"revokedDeviceKeys":{"sha256:aa":{"revokedAtChainSeq":4,"revokedAtHeadHash":"aaa"}}`,
		"v0.1.27": `"revokedDeviceKeys":["sha256:aa"],"revokedDeviceKeySeq":{"sha256:aa":7}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "policy.json")
			writeFile(t, path, []byte(`{"version":1,"revokedGrants":["g1"],`+table+`,"revocationSeq":12}`))
			st, err := Open(path, "", "", nil, testVerifier)
			if err != nil {
				t.Fatal(err)
			}
			if _, grant := st.state.Revoked["g1"]; len(st.RevokedKeys()) != 0 || st.RevocationSeq() != 12 || !grant {
				t.Fatalf("opened with %+v at %d", st.state, st.RevocationSeq())
			}
			if err := st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: "u1", KeyID: "sha256:aa", RevokedAtChainSeq: 4, RevokedAtHeadHash: "aaa"}}); err != nil {
				t.Fatal(err)
			}
			if saved := string(mustRead(t, path)); strings.Contains(saved, "revokedDeviceKey") {
				t.Fatal("the old table was saved again", saved)
			}
			if st, err = Open(path, "", "", nil, testVerifier); err != nil || !st.RevokedKeys().Has("u1", "sha256:aa") {
				t.Fatal("the named revocation was lost", err)
			}
		})
	}
}

// PROTOCOL.md 12.35 rule 5: a revocation counts only for the member whose chain it names.
func TestRevocationNamesItsMember(t *testing.T) {
	f := newProofFixture(t)
	const other = "0f0e0d0c-0b0a-4908-8706-050403020100"
	device := policy.KeyIDFor(f.device)
	revoke := func(user, key string) {
		t.Helper()
		if err := f.st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: user, KeyID: key, RevokedAtChainSeq: 1, RevokedAtHeadHash: otherHead}}); err != nil {
			t.Fatal(err)
		}
	}
	next := func() error {
		version, head := f.st.Version()
		_, err := f.st.Accept(f.owner.envelope(t, baseDoc(f.owner, version+1, head, f.now)), f.now)
		return err
	}
	revoke(other, device)
	revoke(other, f.owner.pin.ID)
	req, err := f.st.VerifyRequester(f.proof, f.noise)
	if err != nil {
		t.Fatal("another member's revocation refused the chain", err)
	}
	target := Target{Service: "db", Port: 5432, GrantID: g1ID}
	if d := f.st.Authorize(f.now, req, KindForward, target); !d.Allowed {
		t.Fatal("another member's revocation refused the device", d.Reason)
	}
	if err := next(); err != nil {
		t.Fatal("another member's revocation refused the signer", err)
	}
	revoke(f.owner.userID, device)
	if d := f.st.Authorize(f.now, req, KindForward, target); d.Reason != "device_key_revoked" {
		t.Fatal("the member's own revocation did not count", d)
	}
	revoke(f.owner.userID, f.owner.pin.ID)
	if _, err := f.st.VerifyRequester(f.proof, f.noise); err == nil {
		t.Fatal("the member's own revocation did not count for the chain")
	}
	if err := next(); policy.CodeOf(err) != policy.CodeRevokedSignerFork {
		t.Fatal("the member's own revocation did not count for the signer", err)
	}
}
