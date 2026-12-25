package forward

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Browser terminal streams on the target (PROTOCOL.md 12.8): a v2 requester proof opens SSH only, the relay's
// requester must be the terminal key, and the stream ends at the key's expiresAt or on revocation.

// fxTerminal is a browser terminal of the fixture owner: a Passkey the root linked, and the terminal key it
// signed for fxMachineID.
type fxTerminal struct {
	keyID   string
	passkey policy.PinnedKey
	noise   noise.Keypair
	proof   policy.RequesterProof
	issued  time.Time
}

func newFxTerminal(t *testing.T, o fxOwner, issued time.Time) fxTerminal {
	t.Helper()
	return newFxTerminalFor(t, o, issued, 8*time.Hour)
}

func newFxTerminalFor(t *testing.T, o fxOwner, issued time.Time, lifetime time.Duration) fxTerminal {
	t.Helper()
	// The owner's Passkey, linked by the root at chain position 1.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, _ := priv.PublicKey.Bytes()
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:65]})
	passkey, err := policy.NewWebAuthnKey(cose)
	if err != nil {
		t.Fatal(err)
	}
	rootPayload, _ := policy.DecodeBase64URL(o.root.Payload)
	linkPayload, _ := jcs.Marshal(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: o.userID, ChainSeq: 1, PrevHash: policy.HashBase64URL(rootPayload),
		NewKey: passkey.Ref("passkey"), Label: "passkey",
	})
	linkSig, err := policy.SignEd25519(o.pin, o.priv, linkPayload)
	if err != nil {
		t.Fatal(err)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := policy.NewEd25519Key(pub)
	if err != nil {
		t.Fatal(err)
	}
	n := newKeypair(t)
	payload, err := jcs.Marshal(policy.TerminalKeyDoc{
		Type: policy.TypeTerminalKey, UserID: o.userID, MachineID: fxMachineID,
		PublicKey: policy.EncodeBase64URL(pub), KeyID: key.ID,
		NoiseKey: policy.EncodeBase64URL(n.Public), NoiseKeyID: policy.KeyIDFor(n.Public),
		Label: "終端機", Nonce: policy.EncodeBase64URL(make([]byte, 16)),
		IssuedAt: policy.NewTimestamp(issued), ExpiresAt: policy.NewTimestamp(issued.Add(lifetime)),
	})
	if err != nil {
		t.Fatal(err)
	}
	terminal := policy.NewEnvelope(payload, passkeySign(t, priv, passkey, payload))
	return fxTerminal{
		keyID: key.ID, passkey: passkey, noise: n, issued: issued,
		proof: policy.RequesterProof{
			Links:    []policy.Envelope{o.root, policy.NewEnvelope(linkPayload, linkSig)},
			Terminal: &terminal,
		},
	}
}

// passkeySign is a software Passkey assertion over payload for fxVerifier's RP and origin (UP and UV).
func passkeySign(t *testing.T, priv *ecdsa.PrivateKey, pin policy.PinnedKey, payload []byte) policy.Signature {
	t.Helper()
	rp := sha256.Sum256([]byte(fxVerifier.RPID))
	authData := binary.BigEndian.AppendUint32(append(rp[:], 0x05), 1)
	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": policy.HashBase64URL(payload), "origin": fxVerifier.Origins[0], "crossOrigin": false})
	cd := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), cd[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return policy.Signature{
		Type: policy.KeyTypeWebAuthn, KeyID: pin.ID, Signature: policy.EncodeBase64URL(sig),
		AuthenticatorData: policy.EncodeBase64URL(authData), ClientDataJSON: policy.EncodeBase64URL(clientData),
	}
}

// fakeClock is the target manager's clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// terminalTarget is a target manager on clock whose sshd (and any other local service) is an echo. Dials are
// recorded.
func terminalTarget(t *testing.T, ctx context.Context, w fxWorld, gate SSHGate, clock *fakeClock, dialed *[]string) (*fakeSession, *Manager) {
	t.Helper()
	var mu sync.Mutex
	m, err := NewManager(Config{
		GOOS: "linux", StateDir: t.TempDir(), HostsPath: filepath.Join(t.TempDir(), "hosts"),
		Self: Self{Noise: w.target}, Policy: w.targetStore, Net: newFakeNet(), SSH: gate, Now: clock.Now,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Dial: func(_ context.Context, addr string) (net.Conn, error) {
			mu.Lock()
			*dialed = append(*dialed, addr)
			mu.Unlock()
			client, server := net.Pipe()
			go func() { _, _ = io.Copy(server, server) }()
			return client, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cs, ts := sessionPair()
	go m.Serve(ctx, ts)
	t.Cleanup(func() { _ = cs.Close() })
	return cs, m
}

// openTerminal runs the browser's sequence after the relay hello: header (requester as the relay sets it),
// the v2 proof, and the Noise handshake with static.
func openTerminal(ctx context.Context, cs *fakeSession, hdr *controlv1.StreamHeader, proof policy.RequesterProof, static noise.Keypair, target []byte) (*noise.Conn, error) {
	st, err := cs.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	return clientstream.Open(ctx, st, clientstream.Request{Header: hdr, Proof: proof, Static: static, TargetNoise: target})
}

func echoOnce(t *testing.T, conn io.ReadWriteCloser) {
	t.Helper()
	_ = setDeadline(conn, time.Now().Add(5*time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func expectClosed(t *testing.T, conn io.ReadWriteCloser) {
	t.Helper()
	_ = setDeadline(conn, time.Now().Add(5*time.Second))
	_, err := conn.Read(make([]byte, 1))
	if timeout := net.Error(nil); err == nil || errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("terminal stream still open", err)
	}
}

func TestTerminalSSHAccepted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	now := time.Now().UTC().Truncate(time.Second)
	clock := &fakeClock{now: now}
	gate := &fakeGate{allow: true}
	var dialed []string
	cs, _ := terminalTarget(t, ctx, w, gate, clock, &dialed)
	term := newFxTerminal(t, w.owner, now)

	hdr := clientstream.NewSSHHeader(w.owner.userID, term.keyID, fxMachineID, fxGrantID, "alice")
	conn, err := openTerminal(ctx, cs, hdr, term.proof, term.noise, w.target.Public)
	if err != nil {
		t.Fatalf("terminal stream refused: %v", err)
	}
	defer func() { _ = conn.Close() }()
	echoOnce(t, conn)
	if len(dialed) != 1 || dialed[0] != "127.0.0.1:22" {
		t.Fatalf("dialed %v", dialed)
	}
	gate.mu.Lock()
	asked := gate.asked
	gate.mu.Unlock()
	if len(asked) != 1 || asked[0].DeviceKeyID != term.keyID || asked[0].UserID != w.owner.userID || asked[0].RootKeyID != w.owner.pin.ID || !asked[0].Owner {
		t.Fatalf("gate asked %+v", asked)
	}
}

func TestTerminalStreamRefusals(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := newFxWorld(t, sshGrant)
	now := time.Now().UTC().Truncate(time.Second)
	term := newFxTerminal(t, w.owner, now)
	other := newKeypair(t)
	sshHdr := func() *controlv1.StreamHeader {
		return clientstream.NewSSHHeader(w.owner.userID, term.keyID, fxMachineID, fxGrantID, "alice")
	}
	cases := map[string]struct {
		hdr    *controlv1.StreamHeader
		static noise.Keypair
		at     time.Time
	}{
		"relay requester is another device": {clientstream.NewSSHHeader(w.owner.userID, w.deviceKeyID, fxMachineID, fxGrantID, "alice"), term.noise, now},
		"relay requester is another user":   {clientstream.NewSSHHeader("99999999-2222-4333-8444-555555555555", term.keyID, fxMachineID, fxGrantID, "alice"), term.noise, now},
		"noise key of another browser":      {sshHdr(), other, now},
		"open window closed":                {sshHdr(), term.noise, now.Add(11 * time.Minute)},
		"forward with a terminal key": {&controlv1.StreamHeader{
			Kind: controlv1.StreamHeader_KIND_FORWARD, Service: "jupyter", Port: 8888,
			Requester: &controlv1.Requester{UserId: w.owner.userID, DeviceKeyId: term.keyID},
			GrantId:   fxGrantID, TargetMachineId: fxMachineID,
		}, term.noise, now},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var dialed []string
			cs, _ := terminalTarget(t, ctx, w, &fakeGate{allow: true}, &fakeClock{now: c.at}, &dialed)
			if conn, err := openTerminal(ctx, cs, c.hdr, term.proof, c.static, w.target.Public); err == nil {
				_ = conn.Close()
				t.Fatal("terminal stream opened")
			}
			if len(dialed) != 0 {
				t.Fatalf("dialed %v for a refused stream", dialed)
			}
		})
	}
}

// An open terminal stream stays up past the open window and ends at expiresAt (Recheck at a later clock, or
// the timer), or when its key, signer or the user is revoked.
func TestTerminalStreamLifetime(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	open := func(t *testing.T, w fxWorld, term fxTerminal, clock *fakeClock) (*noise.Conn, *Manager) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		var dialed []string
		cs, m := terminalTarget(t, ctx, w, &fakeGate{allow: true}, clock, &dialed)
		conn, err := openTerminal(ctx, cs, clientstream.NewSSHHeader(w.owner.userID, term.keyID, fxMachineID, fxGrantID, "alice"), term.proof, term.noise, w.target.Public)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		echoOnce(t, conn)
		return conn, m
	}

	t.Run("expiresAt", func(t *testing.T) {
		w := newFxWorld(t, sshGrant)
		term := newFxTerminal(t, w.owner, now)
		clock := &fakeClock{now: now}
		conn, m := open(t, w, term, clock)
		clock.set(now.Add(7 * time.Hour)) // past the open window, before expiresAt
		m.Recheck()
		echoOnce(t, conn)
		clock.set(now.Add(8 * time.Hour))
		m.Recheck()
		expectClosed(t, conn)
	})
	t.Run("expiry timer", func(t *testing.T) {
		// No Recheck runs: the stream's own timer ends it at expiresAt (here one second after issuance).
		w := newFxWorld(t, sshGrant)
		term := newFxTerminalFor(t, w.owner, now, time.Second)
		conn, _ := open(t, w, term, &fakeClock{now: now})
		expectClosed(t, conn)
	})
	for _, which := range []string{"terminal", "passkey"} {
		t.Run("revoked "+which, func(t *testing.T) {
			w := newFxWorld(t, sshGrant)
			term := newFxTerminal(t, w.owner, now)
			conn, m := open(t, w, term, &fakeClock{now: now})
			id := map[string]string{"terminal": term.keyID, "passkey": term.passkey.ID}[which]
			if err := w.targetStore.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: w.owner.userID, KeyID: id}}); err != nil {
				t.Fatal(err)
			}
			for sp := range m.splices {
				if err := m.proofLive(now, sp); err == nil || err.Error() != "terminal_key_revoked" {
					t.Fatal("the log would not say why the terminal ended", err)
				}
			}
			m.Recheck()
			expectClosed(t, conn)
		})
	}
	// A revoked chain root ends the stream only when the chain is not the one it was revoked in (PROTOCOL.md 12.35).
	for _, fork := range []bool{false, true} {
		t.Run(fmt.Sprintf("revoked root, fork %v", fork), func(t *testing.T) {
			w := newFxWorld(t, sshGrant)
			term := newFxTerminal(t, w.owner, now)
			conn, m := open(t, w, term, &fakeClock{now: now})
			links := term.proof.Links
			head, err := policy.LinkHeadHash(links[len(links)-1])
			if err != nil {
				t.Fatal(err)
			}
			if fork {
				head = policy.HashBase64URL([]byte("another chain"))
			}
			if err := w.targetStore.ApplyDeviceKeyRevocations([]policy.KeyRevocation{{UserID: w.owner.userID, KeyID: w.owner.pin.ID, RevokedAtChainSeq: uint64(len(links)), RevokedAtHeadHash: head}}); err != nil {
				t.Fatal(err)
			}
			m.Recheck()
			if fork {
				expectClosed(t, conn)
				return
			}
			echoOnce(t, conn)
		})
	}
}

// The proof frame after the StreamHeader is one JSON object: links alone for a device, links and the terminal key for
// a browser. The old array form and malformed objects are refused.
func TestReadRequesterProofObjectOnly(t *testing.T) {
	w := newFxWorld(t, sshGrant)
	term := newFxTerminal(t, w.owner, time.Now())
	frame := func(body []byte) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
	}

	var device bytes.Buffer
	if err := clientstream.WriteRequesterProof(&device, policy.RequesterProof{Links: w.proof}); err != nil {
		t.Fatal(err)
	}
	got, err := clientstream.ReadRequesterProof(&device)
	if err != nil || got.Terminal != nil || len(got.Links) != len(w.proof) {
		t.Fatalf("device: %+v %v", got, err)
	}

	var browser bytes.Buffer
	if err := clientstream.WriteRequesterProof(&browser, term.proof); err != nil {
		t.Fatal(err)
	}
	got, err = clientstream.ReadRequesterProof(&browser)
	if err != nil || got.Terminal == nil || len(got.Links) != 2 {
		t.Fatalf("browser: %+v %v", got, err)
	}

	array, _ := json.Marshal(w.proof)
	body, _ := policy.MarshalRequesterProof(term.proof)
	for name, raw := range map[string][]byte{
		"array form":      array,
		"unknown member":  append(bytes.TrimSuffix(body, []byte("}")), `,"x":1}`...),
		"trailing data":   append(append([]byte{}, body...), " {}"...),
		"null delegation": append(bytes.TrimSuffix(body, []byte("}")), `,"delegation":null}`...),
		"no links":        []byte(`{"links":[]}`),
	} {
		if _, err := clientstream.ReadRequesterProof(bytes.NewReader(frame(raw))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
