package core

import (
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

var revVerifier = policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}}

// revocationDaemon returns a daemon whose policy store and directory are kept in a temporary directory.
func revocationDaemon(t *testing.T, withDirectory bool) (*Daemon, *policystore.Store) {
	t.Helper()
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy.json"), "", "", nil, revVerifier)
	if err != nil {
		t.Fatal(err)
	}
	deps := Deps{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Policy: store, Now: time.Now}
	if withDirectory {
		cache, err := directory.OpenCache(filepath.Join(dir, "directory.json"), time.Now)
		if err != nil {
			t.Fatal(err)
		}
		cache.SetAdminRoster("", revVerifier, nil)
		deps.Directory = cache
	}
	return New(deps), store
}

func unsignedKeyItem(seq uint64, keyID string, chainSeq uint64) *controlv1.Revocation {
	return &controlv1.Revocation{
		Seq: seq, Kind: "device_key", SubjectId: keyID, RevokedAtChainSeq: chainSeq,
		RevokedAtHeadHash: policy.HashBase64URL([]byte{byte(chainSeq)}),
	}
}

// A device key position with no signed document is taken as served, but only lowers a recorded position.
func TestRelayUnsignedDeviceKeyPositionOnlyLowers(t *testing.T) {
	d, store := revocationDaemon(t, true)
	key := policy.KeyIDFor([]byte("laptop"))

	seq, err := d.applyRevocations(&controlv1.Revocations{Items: []*controlv1.Revocation{unsignedKeyItem(1, key, 5)}})
	if err != nil || seq != 1 {
		t.Fatalf("seq %d err %v, want seq 1", seq, err)
	}
	if got := store.MachineState().RevokedKeys[key]; got.ChainSeq != 5 {
		t.Fatalf("position = %+v, want chain 5", got)
	}
	if _, err := d.applyRevocations(&controlv1.Revocations{Items: []*controlv1.Revocation{unsignedKeyItem(2, key, 9)}}); err != nil {
		t.Fatal(err)
	}
	if got := store.MachineState().RevokedKeys[key]; got.ChainSeq != 5 {
		t.Fatalf("a later higher position raised the revocation to %+v", got)
	}
}

// A signed document that does not verify is not counted as a signed revocation, but the item's position still counts as
// an unsigned one (a revocation only removes trust), and the sequence advances.
func TestRelayForgedSignedRevocationCountsAsUnsigned(t *testing.T) {
	d, store := revocationDaemon(t, true)
	key := policy.KeyIDFor([]byte("victim"))
	head := policy.HashBase64URL([]byte{1})
	doc, err := json.Marshal(policy.KeyRevocation{
		Type: policy.TypeKeyRevocation, UserID: "7f000000-0000-4000-8000-000000000001", KeyID: key,
		RevokedAtChainSeq: 1, RevokedAtHeadHash: head,
		IssuedAt: policy.NewTimestamp(time.Now()),
	})
	if err != nil {
		t.Fatal(err)
	}
	forged := policy.Envelope{
		Payload:    policy.EncodeBase64URL(doc),
		Signatures: []policy.Signature{{Type: policy.KeyTypeEd25519, KeyID: policy.KeyIDFor([]byte("attacker")), Signature: policy.EncodeBase64URL(make([]byte, 64))}},
	}
	raw, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	item := &controlv1.Revocation{Seq: 1, Kind: "device_key", SubjectId: key, RevokedAtChainSeq: 1, RevokedAtHeadHash: head, KeyRevocation: raw}
	seq, err := d.applyRevocations(&controlv1.Revocations{Items: []*controlv1.Revocation{item}})
	if err != nil || seq != 1 {
		t.Fatalf("seq %d err %v, want seq 1 without error", seq, err)
	}
	if got := store.MachineState().RevokedKeys[key]; got.ChainSeq != 1 || got.HeadHash != head {
		t.Fatalf("position = %+v, want the fallback at chain 1", got)
	}
}

// A malformed document falls back to the item's position the same way.
func TestRelayMalformedDocumentCountsAsUnsigned(t *testing.T) {
	d, store := revocationDaemon(t, true)
	key := policy.KeyIDFor([]byte("laptop"))
	item := unsignedKeyItem(1, key, 3)
	item.KeyRevocation = []byte("not json")
	if _, err := d.applyRevocations(&controlv1.Revocations{Items: []*controlv1.Revocation{item}}); err != nil {
		t.Fatal(err)
	}
	if got := store.MachineState().RevokedKeys[key]; got.ChainSeq != 3 {
		t.Fatalf("position = %+v, want the fallback at chain 3", got)
	}
}

// Device-key items need the directory to verify them. Without one the batch is refused, and the sequence stays
// unacknowledged, rather than trusting the relay's positions.
func TestRelayDeviceKeyNeedsDirectory(t *testing.T) {
	d, store := revocationDaemon(t, false)
	key := policy.KeyIDFor([]byte("laptop"))
	if _, err := d.applyRevocations(&controlv1.Revocations{Items: []*controlv1.Revocation{unsignedKeyItem(1, key, 2)}}); err == nil {
		t.Fatal("a device-key batch was applied without a directory")
	}
	if _, revoked := store.MachineState().RevokedKeys[key]; revoked || store.RevocationSeq() != 0 {
		t.Fatalf("state changed without a directory: revoked=%v seq=%d", revoked, store.RevocationSeq())
	}
}
