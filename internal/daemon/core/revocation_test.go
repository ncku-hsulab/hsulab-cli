package core

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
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
		cache.SetVerifier(revVerifier, nil)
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

// A device key with no signed document is not revoked by its position, and the sequence still advances. The end of every
// browser key arrives this way, so it is no warning.
func TestRelayUnsignedDeviceKeyIgnored(t *testing.T) {
	d, store := revocationDaemon(t, true)
	var logged bytes.Buffer
	d.deps.Log = slog.New(slog.NewTextHandler(&logged, nil))
	d.deps.Directory.SetVerifier(revVerifier, d.deps.Log)
	key := policy.KeyIDFor([]byte("laptop"))
	seq, err := d.applyRevocations(&controlv1.Revocations{Items: []*controlv1.Revocation{unsignedKeyItem(1, key, 5)}})
	if err != nil || seq != 1 {
		t.Fatalf("seq %d err %v, want seq 1 without error", seq, err)
	}
	if len(store.RevokedKeys()) != 0 {
		t.Fatal("an unsigned relay position revoked the device key")
	}
	if logged.Len() != 0 {
		t.Fatalf("logged %s", logged.String())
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
	if len(store.RevokedKeys()) != 0 {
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
	if len(store.RevokedKeys()) != 0 {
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
	if revoked := store.RevokedKeys(); len(revoked) != 0 || store.RevocationSeq() != 0 {
		t.Fatalf("state changed without a directory: revoked=%v seq=%d", revoked, store.RevocationSeq())
	}
}

// laptops extends the owner's chain in links by n computers that the root linked.
func (w *memberKeyWorld) laptops(links []policy.Envelope, n int) ([]testKey, []policy.Envelope) {
	w.t.Helper()
	links = slices.Clone(links)
	var added []testKey
	for range n {
		head, err := policy.LinkHeadHash(links[len(links)-1])
		if err != nil {
			w.t.Fatal(err)
		}
		k := newTestKey(w.t)
		payload, err := jcs.Marshal(policy.DeviceLink{
			Type: policy.TypeDeviceLink, UserID: portalLinkUser, ChainSeq: uint64(len(links)), PrevHash: head,
			NewKey: k.pin.Ref("laptop"), NoiseKey: policy.EncodeBase64URL(make([]byte, 32)), Label: "laptop",
		})
		if err != nil {
			w.t.Fatal(err)
		}
		links = append(links, w.root.sign(w.t, payload))
		added = append(added, k)
	}
	return added, links
}

// revocation is signer's document that revokes key at the end of the chain in links.
func (w *memberKeyWorld) revocation(signer, key testKey, links []policy.Envelope) policy.Envelope {
	w.t.Helper()
	head, err := policy.LinkHeadHash(links[len(links)-1])
	if err != nil {
		w.t.Fatal(err)
	}
	payload, err := jcs.Marshal(policy.KeyRevocation{
		Type: policy.TypeKeyRevocation, UserID: portalLinkUser, KeyID: key.pin.ID,
		RevokedAtChainSeq: uint64(len(links)), RevokedAtHeadHash: head, IssuedAt: policy.NewTimestamp(time.Now()),
	})
	if err != nil {
		w.t.Fatal(err)
	}
	env := signer.sign(w.t, payload)
	env.Chains = []policy.ChainProof{{Links: links}}
	return env
}

// relays delivers env as the relay does, at a feed position that the daemon has seen before.
func (w *memberKeyWorld) relays(env policy.Envelope) {
	w.t.Helper()
	raw, err := json.Marshal(env)
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.d.applyRevocations(&controlv1.Revocations{Items: []*controlv1.Revocation{{Seq: 1, Kind: "device_key", KeyRevocation: raw}}}); err != nil {
		w.t.Fatal(err)
	}
}

// lists delivers env in Portal's signed snapshot.
func (w *memberKeyWorld) lists(env policy.Envelope) {
	w.t.Helper()
	body, err := json.Marshal(directory.Snapshot{
		Format: 1, Generation: 1, KeyID: w.stream.pin.ID, IssuedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Users: []directory.User{}, Roles: []directory.Role{}, Revocations: []directory.SnapshotRevocation{{Envelope: &env}},
	})
	if err != nil {
		w.t.Fatal(err)
	}
	if !w.d.loadPortalKeys(w.t.Context()) {
		w.t.Fatal("no Portal keys")
	}
	w.d.acceptDirectoryProof(directory.Proof{
		Body: string(body), Signature: policy.EncodeBase64URL(ed25519.Sign(w.stream.priv, body)), KID: w.stream.pin.ID,
	})
}

// PROTOCOL.md 12.35 rule 9: a daemon that starts on a state file of v0.1.42 records the revocations as soon as the relay
// or the directory sends the signed documents, although the file says that their feed positions were applied. Until then
// its table is empty.
func TestOldStateGetsNamedRevocations(t *testing.T) {
	for name, deliver := range map[string]func(*memberKeyWorld, policy.Envelope){
		"relay":     (*memberKeyWorld).relays,
		"directory": (*memberKeyWorld).lists,
	} {
		t.Run(name, func(t *testing.T) {
			w := newMemberKeyWorld(t, time.Hour)
			w.enroll()
			laptops, links := w.laptops(w.links[:1], 1)
			var fields map[string]any
			raw, err := os.ReadFile(w.path)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			fields["revocationSeq"] = 9
			fields["revokedDeviceKeys"] = map[string]policy.RevokedKey{laptops[0].pin.ID: {ChainSeq: 2, HeadHash: "old"}}
			if raw, err = json.Marshal(fields); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(w.path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if w.store, err = policystore.Open(w.path, "11111111-2222-4333-8444-555555555555", w.machine.KeyID(), nil, revVerifier); err != nil {
				t.Fatal(err)
			}
			w.d.deps.Policy = w.store
			if len(w.store.RevokedKeys()) != 0 {
				t.Fatal("the old table was read", w.store.RevokedKeys())
			}
			deliver(w, w.revocation(w.root, laptops[0], links))
			if !w.store.RevokedKeys().Has(portalLinkUser, laptops[0].pin.ID) || w.store.RevocationSeq() != 9 {
				t.Fatal("not recorded", w.store.RevokedKeys(), w.store.RevocationSeq())
			}
		})
	}
}

// A key that this daemon's table holds as revoked revokes nothing itself.
func TestRevokedKeyCannotRevoke(t *testing.T) {
	for name, revokedFirst := range map[string]bool{"live signer": false, "revoked signer": true} {
		t.Run(name, func(t *testing.T) {
			w := newMemberKeyWorld(t, time.Hour)
			w.enroll()
			laptops, links := w.laptops(w.links[:1], 2)
			if revokedFirst {
				w.relays(w.revocation(w.root, laptops[0], links[:2]))
			}
			w.relays(w.revocation(laptops[0], laptops[1], links))
			if got := w.store.RevokedKeys().Has(portalLinkUser, laptops[1].pin.ID); got == revokedFirst {
				t.Fatalf("revoked %v", got)
			}
		})
	}
}

// A revocation in the held snapshot whose chain needs a member key counts as soon as Portal lists that key.
func TestSnapshotRevocationWaitsForMemberKey(t *testing.T) {
	w := newMemberKeyWorld(t, time.Hour)
	w.enroll()
	laptops, links := w.laptops(w.links, 1)
	revoked := func() bool { return w.store.RevokedKeys().Has(portalLinkUser, laptops[0].pin.ID) }
	w.lists(w.revocation(w.root, laptops[0], links))
	if revoked() {
		t.Fatal("a chain with an unknown member key counted")
	}
	w.listed.Store(true)
	if !w.d.refreshPortalKeys(t.Context(), func(*controlv1.Envelope) {}) || !revoked() {
		t.Fatal("the held snapshot was not checked again with the new member key")
	}
}
