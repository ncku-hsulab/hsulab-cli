// Command smokeworld is the offline Connect side of the release smoke test (tools/daemonsmoke.sh). It never talks to
// production: every key is a throwaway made by `init`.
//
//	smokeworld init <dir>                       keys, a TLS CA and certificates for relay.smoke and portal.smoke
//	smokeworld genesis <dir> < identity.json     a `hsulab daemon genesis` request for the daemon whose identity is read
//	smokeworld serve <dir> <relay> <portal>      a relay (TLS over TCP, yamux) and a Portal origin (HTTPS stream keys)
//
// The genesis policy turns on SSH with Portal certificates, maps the owner and a grantee to a local account and holds a
// user grant, so the daemon that accepts it writes the policy, the principals index, the tunnel table and the machine
// proof. The relay then gives each daemon what Connect gives a real one: a signed directory snapshot (with a signed
// device-key revocation in it) and one revocation batch (that grant, and the same device key), so the daemon also writes
// its directory state, the Portal key set and its revocation table. Each Hello the relay receives is appended to
// <dir>/hellos.jsonl, so the caller can see what state a daemon reports after a restart.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// Account is the local account the smoke policy maps the owner and the grantee to.
const Account = "hsulab-test"

// GrantID is the user grant the policy holds and the revocation batch revokes.
const GrantID = "aaaaaaaa-1111-4111-8111-111111111111"

// RevocationSeq is the sequence of the relay's one revocation batch: the grant (1) and the device key (2).
const RevocationSeq = 2

// world is everything init makes. The private keys are throwaway test keys.
type world struct {
	Owner, Grantee, Laptop, Stream []byte // Ed25519 seeds
	// MachineLink is the owner's chain entry for the machine (seq 1), set by genesis; LaptopLink (seq 2) follows it.
	MachineLink *policy.Envelope `json:",omitempty"`
	LaptopLink  *policy.Envelope `json:",omitempty"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "smokeworld:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: smokeworld init|genesis|serve <dir> [args]")
	}
	dir := args[1]
	switch args[0] {
	case "init":
		return initWorld(dir)
	case "genesis":
		return genesis(dir)
	case "serve":
		if len(args) != 4 {
			return errors.New("usage: smokeworld serve <dir> <relay addr> <portal addr>")
		}
		return serve(dir, args[2], args[3])
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func seed() []byte {
	b := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(b)
	return b
}

func initWorld(dir string) error {
	w := world{Owner: seed(), Grantee: seed(), Laptop: seed(), Stream: seed()}
	if err := saveWorld(dir, w); err != nil {
		return err
	}
	return writeCerts(dir)
}

func loadWorld(dir string) (world, error) {
	var w world
	data, err := os.ReadFile(filepath.Join(dir, "world.json")) //nolint:gosec // dir is the caller's scratch directory
	if err != nil {
		return w, err
	}
	return w, json.Unmarshal(data, &w)
}

func saveWorld(dir string, w world) error {
	data, err := json.Marshal(w)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "world.json"), data, 0o600) //nolint:gosec // dir is the caller's scratch directory
}

// chain is a user whose device-link chain starts with an Ed25519 root.
type chain struct {
	userID string
	priv   ed25519.PrivateKey
	pin    policy.PinnedKey
	root   policy.Envelope
}

func chainOf(s []byte) (chain, error) {
	priv := ed25519.NewKeyFromSeed(s)
	pub := priv.Public().(ed25519.PublicKey)
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		return chain{}, err
	}
	c := chain{userID: uuidOf(pub), priv: priv, pin: pin}
	c.root, err = c.signedDoc(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: c.userID, ChainSeq: 0, NewKey: pin.Ref("root"),
		NoiseKey: raw(make([]byte, 32)), Label: "root",
	})
	return c, err
}

func (c chain) signed(payload []byte) (policy.Envelope, error) {
	sig, err := policy.SignEd25519(c.pin, c.priv, payload)
	if err != nil {
		return policy.Envelope{}, err
	}
	return policy.NewEnvelope(payload, sig), nil
}

func (c chain) signedDoc(doc any) (policy.Envelope, error) {
	payload, err := jcs.Marshal(doc)
	if err != nil {
		return policy.Envelope{}, err
	}
	return c.signed(payload)
}

// link is the chain entry after prev for an Ed25519 key.
func (c chain) link(prev policy.Envelope, seq uint64, pub, noise []byte, label, kind string) (policy.DeviceLink, error) {
	head, err := policy.LinkHeadHash(prev)
	if err != nil {
		return policy.DeviceLink{}, err
	}
	key, err := policy.NewEd25519Key(pub)
	if err != nil {
		return policy.DeviceLink{}, err
	}
	return policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: c.userID, ChainSeq: seq, PrevHash: head,
		NewKey: key.Ref(label), NoiseKey: raw(noise), Label: label, Kind: kind,
	}, nil
}

func genesis(dir string) error {
	w, err := loadWorld(dir)
	if err != nil {
		return err
	}
	var id localapi.Identity
	if err := json.NewDecoder(os.Stdin).Decode(&id); err != nil {
		return fmt.Errorf("identity: %w", err)
	}
	machinePub, err := policy.DecodeBase64URL(id.Ed25519)
	if err != nil {
		return fmt.Errorf("ed25519PublicKey: %w", err)
	}
	noise, err := policy.DecodeBase64URL(id.X25519)
	if err != nil {
		return fmt.Errorf("x25519PublicKey: %w", err)
	}
	if policy.KeyIDFor(machinePub) != id.MachineKeyID {
		return errors.New("machineKeyId does not name ed25519PublicKey")
	}
	owner, err := chainOf(w.Owner)
	if err != nil {
		return err
	}
	grantee, err := chainOf(w.Grantee)
	if err != nil {
		return err
	}
	doc := policy.MachinePolicy{
		Type: "hsulab.machine-policy/1", MachineID: uuidOf(machinePub), MachineKeyID: id.MachineKeyID,
		OwnerUserID: owner.userID, NoiseKeyID: policy.KeyIDFor(noise), Version: 1, Kind: "PERSONAL",
		Signers:       []policy.SignerChain{{UserID: owner.userID, RootKeyID: owner.pin.ID}},
		AdminsAllowed: policy.AdminsAllowed{SSHAccounts: []string{}},
		SSH: policy.SSHPolicy{
			Enabled: true, PortalCert: true,
			AccountMap: []policy.AccountMap{
				{Grantee: policy.Grantee{Type: "user", ID: owner.userID, ChainRootKeyID: owner.pin.ID}, Accounts: []string{Account}},
				{Grantee: policy.Grantee{Type: "user", ID: grantee.userID, ChainRootKeyID: grantee.pin.ID}, Accounts: []string{Account}},
			},
			SharedServer: policy.SharedServer{Groups: []string{}},
		},
		Services: []policy.Service{{Name: "web", Protocol: "HTTP", Port: 8080, PublicRoute: false}},
		Grants: []policy.Grant{{
			ID: GrantID, Permissions: []string{"VIEW", "SSH"}, SSHAccounts: []string{Account},
			Grantee: policy.Grantee{Type: "user", ID: grantee.userID, ChainRootKeyID: grantee.pin.ID},
		}},
		IssuedAt: policy.NewTimestamp(time.Now().UTC()),
	}
	machineLink, err := owner.link(owner.root, 1, machinePub, noise, "machine", policy.KindMachine)
	if err != nil {
		return err
	}
	payload, err := policy.NewApprovalPayload(doc, machineLink)
	if err != nil {
		return err
	}
	approval, err := owner.signed(payload)
	if err != nil {
		return err
	}
	approval.Chains = []policy.ChainProof{{Links: []policy.Envelope{owner.root}}}
	canonical, err := approval.Canonical()
	if err != nil {
		return err
	}
	machineEnv, err := owner.signedDoc(machineLink)
	if err != nil {
		return err
	}
	// The owner's laptop follows the machine in the chain; the relay revokes it.
	laptop := ed25519.NewKeyFromSeed(w.Laptop).Public().(ed25519.PublicKey)
	laptopLink, err := owner.link(machineEnv, 2, laptop, make([]byte, 32), "laptop", policy.KindDevice)
	if err != nil {
		return err
	}
	laptopEnv, err := owner.signedDoc(laptopLink)
	if err != nil {
		return err
	}
	w.MachineLink, w.LaptopLink = &machineEnv, &laptopEnv
	if err := saveWorld(dir, w); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(localapi.GenesisRequest{
		Signers: doc.Signers, Envelope: canonical, MachineProof: []policy.Envelope{owner.root, machineEnv},
	})
}

// laptopRevocation is the owner's signed revocation of the laptop key at chain position 3 (self path: the root signs).
func laptopRevocation(w world) (policy.Envelope, policy.KeyRevocation, error) {
	if w.LaptopLink == nil {
		return policy.Envelope{}, policy.KeyRevocation{}, errors.New("run genesis first")
	}
	owner, err := chainOf(w.Owner)
	if err != nil {
		return policy.Envelope{}, policy.KeyRevocation{}, err
	}
	head, err := policy.LinkHeadHash(*w.LaptopLink)
	if err != nil {
		return policy.Envelope{}, policy.KeyRevocation{}, err
	}
	doc := policy.KeyRevocation{
		Type: policy.TypeKeyRevocation, UserID: owner.userID,
		KeyID:             policy.KeyIDFor(ed25519.NewKeyFromSeed(w.Laptop).Public().(ed25519.PublicKey)),
		RevokedAtChainSeq: 3, RevokedAtHeadHash: head, IssuedAt: policy.NewTimestamp(time.Now().UTC()),
	}
	env, err := owner.signedDoc(doc)
	if err != nil {
		return policy.Envelope{}, policy.KeyRevocation{}, err
	}
	env.Chains = []policy.ChainProof{{Links: []policy.Envelope{owner.root, *w.MachineLink, *w.LaptopLink}}}
	return env, doc, nil
}

func streamKey(w world) (ed25519.PrivateKey, directory.JWK) {
	priv := ed25519.NewKeyFromSeed(w.Stream)
	pub := priv.Public().(ed25519.PublicKey)
	return priv, directory.JWK{KID: policy.KeyIDFor(pub), X: raw(pub)}
}

// snapshot is a fresh signed directory snapshot: the owner (Account, with the chain root as Passkey), the grantee, and
// the laptop revocation.
func snapshot(w world, generation uint64) (*controlv1.DirectoryProof, error) {
	owner, err := chainOf(w.Owner)
	if err != nil {
		return nil, err
	}
	grantee, err := chainOf(w.Grantee)
	if err != nil {
		return nil, err
	}
	env, doc, err := laptopRevocation(w)
	if err != nil {
		return nil, err
	}
	priv, jwk := streamKey(w)
	body, err := json.Marshal(directory.Snapshot{
		Format: 1, Generation: generation, KeyID: jwk.KID, IssuedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Users: []directory.User{
			{ID: owner.userID, Username: Account, Status: "ACTIVE", Roles: []string{}, PasskeyKeyIDs: []string{owner.pin.ID}},
			{ID: grantee.userID, Username: "grantee", Status: "ACTIVE", Roles: []string{}, PasskeyKeyIDs: []string{grantee.pin.ID}},
		},
		Roles:       []directory.Role{},
		Revocations: []directory.SnapshotRevocation{{KeyID: doc.KeyID, ChainSeq: doc.RevokedAtChainSeq, HeadHash: doc.RevokedAtHeadHash, Envelope: &env}},
		ChainRoots: []directory.ChainRoot{
			{UserID: owner.userID, RootKeyID: owner.pin.ID, Generation: 1},
			{UserID: grantee.userID, RootKeyID: grantee.pin.ID, Generation: 1},
		},
	})
	if err != nil {
		return nil, err
	}
	return &controlv1.DirectoryProof{Body: body, Signature: ed25519.Sign(priv, body), Kid: jwk.KID}, nil
}

func revocations(w world) (*controlv1.Revocations, error) {
	env, doc, err := laptopRevocation(w)
	if err != nil {
		return nil, err
	}
	signed, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	return &controlv1.Revocations{Seq: RevocationSeq, Items: []*controlv1.Revocation{
		{Seq: 1, Kind: "grant", GrantId: GrantID},
		{
			Seq: 2, Kind: "device_key", SubjectId: doc.KeyID, RevokedAtChainSeq: doc.RevokedAtChainSeq,
			RevokedAtHeadHash: doc.RevokedAtHeadHash, KeyRevocation: signed,
		},
	}}, nil
}

func serve(dir, relayAddr, portalAddr string) error {
	w, err := loadWorld(dir)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key"))
	if err != nil {
		return err
	}
	_, jwk := streamKey(w)
	mux := http.NewServeMux()
	mux.HandleFunc(directory.StreamKeysPath, func(rw http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(rw).Encode(map[string]any{"keys": []directory.JWK{jwk}})
	})
	portal := &http.Server{
		Addr: portalAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
	}
	go func() {
		if err := portal.ListenAndServeTLS("", ""); err != nil {
			fmt.Fprintln(os.Stderr, "smokeworld: portal:", err)
			os.Exit(1)
		}
	}()
	ln, err := tls.Listen("tcp", relayAddr, &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{transport.ALPN},
		ClientAuth: tls.RequireAnyClientCert,
	})
	if err != nil {
		return err
	}
	r := &relay{dir: dir, hellos: filepath.Join(dir, "hellos.jsonl")}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go r.session(conn)
	}
}

type relay struct {
	// dir holds world.json, read again for each session: genesis adds the chain links after serve starts.
	dir        string
	hellos     string
	mu         sync.Mutex
	generation uint64
}

func (r *relay) proof(w world) (*controlv1.DirectoryProof, error) {
	r.mu.Lock()
	r.generation++
	g := r.generation
	r.mu.Unlock()
	return snapshot(w, g)
}

// logf reports a problem of the fake relay on stderr: a smoke failure must name it.
func logf(format string, args ...any) { fmt.Fprintf(os.Stderr, "smokeworld: "+format+"\n", args...) }

func (r *relay) session(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	sess, err := yamux.Server(conn, transport.YamuxConfig())
	if err != nil {
		return
	}
	ctrl, err := sess.Accept()
	if err != nil {
		return
	}
	var wmu sync.Mutex
	send := func(env *controlv1.Envelope) error {
		wmu.Lock()
		defer wmu.Unlock()
		return core.WriteFrame(ctrl, env)
	}
	first, err := core.ReadFrame(ctrl)
	if err != nil || first.GetHello() == nil {
		return
	}
	hello := first.GetHello()
	r.record(hello)
	w, err := loadWorld(r.dir)
	if err != nil {
		logf("world: %v", err)
		return
	}
	if send(&controlv1.Envelope{Body: &controlv1.Envelope_Welcome{Welcome: &controlv1.Welcome{ProtoVersion: core.ProtoVersion, RelayTime: timestamppb.Now(), MaxStreams: 64}}}) != nil {
		return
	}
	// Catch-up as Connect sends it: the snapshot, the revocations the daemon has not seen, then ReplayComplete.
	enrolled := hello.GetMachineId() != ""
	if enrolled {
		p, err := r.proof(w)
		if err != nil {
			logf("snapshot: %v", err)
			return
		}
		_ = send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProof{DirectoryProof: p}})
	}
	if enrolled && hello.GetRevocationsSeen() < RevocationSeq {
		b, err := revocations(w)
		if err != nil {
			logf("revocations: %v", err)
			return
		}
		_ = send(&controlv1.Envelope{Body: &controlv1.Envelope_Revocations{Revocations: b}})
	}
	_ = send(&controlv1.Envelope{Body: &controlv1.Envelope_ReplayComplete{ReplayComplete: &controlv1.ReplayComplete{}}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for ctx.Err() == nil {
		env, err := core.ReadFrame(ctrl)
		if err != nil {
			return
		}
		switch b := env.Body.(type) {
		case *controlv1.Envelope_Ping:
			_ = send(&controlv1.Envelope{Body: &controlv1.Envelope_Pong{Pong: &controlv1.Pong{Nonce: b.Ping.GetNonce()}}})
		case *controlv1.Envelope_DirectoryProofRequest:
			if p, err := r.proof(w); err == nil {
				_ = send(&controlv1.Envelope{Body: &controlv1.Envelope_DirectoryProof{DirectoryProof: p}})
			}
		}
	}
}

// record appends the session's Hello (what the daemon says it runs and has seen) to hellos.jsonl.
func (r *relay) record(h *controlv1.Hello) {
	line, err := protojson.MarshalOptions{UseProtoNames: false}.Marshal(h)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	f, err := os.OpenFile(r.hellos, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.Write(append(line, '\n'))
}

// writeCerts writes ca.pem (the trust root the daemons get through SSL_CERT_FILE) and a server certificate for
// relay.smoke and portal.smoke.
func writeCerts(dir string) error {
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "hsulab smoke CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "relay.smoke"},
		DNSNames: []string{"relay.smoke", "portal.smoke"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, ca, srvPub, caPriv)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(srvPriv)
	if err != nil {
		return err
	}
	files := map[string][]byte{
		"ca.pem":     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		"server.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		"server.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil { //nolint:gosec // throwaway test material the container reads
			return err
		}
	}
	return nil
}

func raw(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// uuidOf derives a version-4-shaped UUID from a public key.
func uuidOf(pub []byte) string {
	h := hex.EncodeToString(pub[:16])
	return h[0:8] + "-" + h[8:12] + "-4" + h[13:16] + "-8" + h[17:20] + "-" + h[20:32]
}
