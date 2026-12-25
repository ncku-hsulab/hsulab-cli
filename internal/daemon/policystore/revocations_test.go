package policystore

import (
	"encoding/json"
	"path/filepath"
	"reflect"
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
	if got := reopened.RevokedKeys("u1"); !reflect.DeepEqual(got, want) {
		t.Fatalf("after restart %+v, want %+v", got, want)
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
	const user = "u1"
	got := st.RevokedKeys(user).Of(user)
	if len(got) != len(want) {
		t.Fatalf("revoked keys %+v, want %+v", got, want)
	}
	for id, at := range want {
		if got[id] != at {
			t.Errorf("%s at %+v, want %+v", id, got[id], at)
		}
	}
	// They name no member, so they are still there for everyone after the next save.
	if err := st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: user, KeyID: "sha256:dd", RevokedAtChainSeq: 2, RevokedAtHeadHash: "ddd"}}); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, "", "", nil, testVerifier)
	if err != nil {
		t.Fatal(err)
	}
	if mine, other := len(reopened.RevokedKeys(user).Of(user)), len(reopened.RevokedKeys("u2").Of("u2")); mine != 4 || other != 3 {
		t.Fatalf("after save %d and %d revoked keys, want 4 and 3", mine, other)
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

// openAsV042 reopens a store from its state file as v0.1.42 would have written it: the revocations by key ID only.
func openAsV042(t *testing.T, st *Store) *Store {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(mustRead(t, st.path), &fields); err != nil {
		t.Fatal(err)
	}
	flat := map[string]policy.RevokedKey{}
	for _, keys := range st.state.RevokedKeys {
		for id, at := range keys {
			flat[id] = at
		}
	}
	delete(fields, "revokedKeys")
	var err error
	if fields["revokedDeviceKeys"], err = json.Marshal(flat); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, st.path, data)
	return openStore(t, st.path, nil)
}

// A state file of v0.1.42 does not say whose a revocation is, so it counts for everyone, for good.
func TestRevocationsOfV042StillCount(t *testing.T) {
	f := newProofFixture(t)
	device := policy.KeyIDFor(f.device)
	req, err := f.st.VerifyRequester(f.proof, f.noise)
	if err != nil {
		t.Fatal(err)
	}
	apply := func(user, key, head string) {
		t.Helper()
		if err := f.st.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: user, KeyID: key, RevokedAtChainSeq: 2, RevokedAtHeadHash: head}}); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(when string) {
		t.Helper()
		if d := f.st.Authorize(f.now, req, KindForward, Target{Service: "db", Port: 5432, GrantID: g1ID}); d.Reason != "device_key_revoked" {
			t.Fatal(when, "the revoked device is allowed", d)
		}
		if _, err := f.st.VerifyRequester(f.proof, f.noise); policy.CodeOf(err) != policy.CodeRevokedSignerFork {
			t.Fatal(when, "the chain of the revoked root counts", err)
		}
		version, headHash := f.st.Version()
		if _, err := f.st.Accept(f.owner.envelope(t, baseDoc(f.owner, version+1, headHash, f.now)), f.now); policy.CodeOf(err) != policy.CodeRevokedSignerFork {
			t.Fatal(when, "the revoked root signs", err)
		}
	}
	apply(f.owner.userID, device, otherHead)
	apply(f.owner.userID, f.owner.pin.ID, otherHead)
	refused("before the update")
	f.st = openAsV042(t, f.st)
	refused("after the update")
	// Another member's document for the same keys does not replace them.
	apply("0f0e0d0c-0b0a-4908-8706-050403020100", device, otherHead)
	apply("0f0e0d0c-0b0a-4908-8706-050403020100", f.owner.pin.ID, otherHead)
	refused("after another member's document")
	f.st = openStore(t, f.st.path, nil)
	refused("after a restart")
}
