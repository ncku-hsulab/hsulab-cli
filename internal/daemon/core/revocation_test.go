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

// unsignedKeyItem is a relay device-key item with a position and no document. Under H-3 it must not revoke anything.
func unsignedKeyItem(seq uint64, keyID string, chainSeq uint64) *controlv1.Revocation {
	return &controlv1.Revocation{
		Seq: seq, Kind: "device_key", SubjectId: keyID, RevokedAtChainSeq: chainSeq,
		RevokedAtHeadHash: policy.HashBase64URL([]byte{byte(chainSeq)}),
	}
}

// A device key with no signed document is not revoked by its position, and the sequence still advances.
func TestRelayUnsignedDeviceKeyIgnored(t *testing.T) {
	d, store := revocationDaemon(t, true)
	key := policy.KeyIDFor([]byte("laptop"))
	seq, err := d.applyRevocations(&controlv1.Revocations{Items: []*controlv1.Revocation{unsignedKeyItem(1, key, 5)}})
	if err != nil || seq != 1 {
		t.Fatalf("seq %d err %v, want seq 1 without error", seq, err)
	}
	if _, revoked := store.MachineState().RevokedKeys[key]; revoked {
		t.Fatal("an unsigned relay position revoked the device key")
	}
}

// A signed document that does not verify is not counted, and its item's position is not used either.
func TestRelayForgedSignedRevocationIgnored(t *testing.T) {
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
	if _, revoked := store.MachineState().RevokedKeys[key]; revoked {
		t.Fatal("a forged signed revocation revoked the device key")
	}
}

// A malformed document is ignored the same way.
func TestRelayMalformedDocumentIgnored(t *testing.T) {
	d, store := revocationDaemon(t, true)
	key := policy.KeyIDFor([]byte("laptop"))
	item := unsignedKeyItem(1, key, 3)
	item.KeyRevocation = []byte("not json")
	if _, err := d.applyRevocations(&controlv1.Revocations{Items: []*controlv1.Revocation{item}}); err != nil {
		t.Fatal(err)
	}
	if _, revoked := store.MachineState().RevokedKeys[key]; revoked {
		t.Fatal("a malformed document revoked the device key")
	}
}

// Device-key items need the directory to verify them. Without one the batch is refused, and the sequence stays
// unacknowledged.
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
