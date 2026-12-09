// Command smokegenesis writes an enrollment for the release smoke test (tools/daemonsmoke.sh): it reads a daemon's
// `hsulab daemon identity -o json` on stdin and prints a `hsulab daemon genesis` request for it, signed by a throwaway
// signer whose chain root is an Ed25519 key. The policy turns on SSH with Portal certificates and holds an owner
// account map and a user grant, so the daemon that accepts it writes the full state an enrolled machine has: the
// policy, the SSH principals index, the tunnel table and the machine proof.
//
//	hsulab daemon identity -o json | go run ./tools/smokegenesis > genesis.json
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// Account is the local account the smoke policy maps the owner and the grantee to.
const Account = "hsulab-test"

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "smokegenesis:", err)
		os.Exit(1)
	}
}

func run(in io.Reader, out io.Writer) error {
	var id localapi.Identity
	if err := json.NewDecoder(in).Decode(&id); err != nil {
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
	owner, err := newChain()
	if err != nil {
		return err
	}
	grantee, err := newChain()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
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
			ID: "aaaaaaaa-1111-4111-8111-111111111111", Permissions: []string{"VIEW", "SSH"}, SSHAccounts: []string{Account},
			Grantee: policy.Grantee{Type: "user", ID: grantee.userID, ChainRootKeyID: grantee.pin.ID},
		}},
		IssuedAt: policy.NewTimestamp(now),
	}
	machineLink, err := owner.machineLink(machinePub, noise)
	if err != nil {
		return err
	}
	payload, err := policy.NewApprovalPayload(doc, machineLink)
	if err != nil {
		return err
	}
	envelope, err := owner.signed(payload)
	if err != nil {
		return err
	}
	envelope.Chains = []policy.ChainProof{{Links: []policy.Envelope{owner.link}}}
	canonical, err := envelope.Canonical()
	if err != nil {
		return err
	}
	linkPayload, err := jcs.Marshal(machineLink)
	if err != nil {
		return err
	}
	linkEnv, err := owner.signed(linkPayload)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(localapi.GenesisRequest{
		Signers: doc.Signers, Envelope: canonical, MachineProof: []policy.Envelope{owner.link, linkEnv},
	})
}

// chain is a user whose device-link chain is only its Ed25519 root.
type chain struct {
	userID string
	priv   ed25519.PrivateKey
	pin    policy.PinnedKey
	link   policy.Envelope
}

func newChain() (chain, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return chain{}, err
	}
	pin, err := policy.NewEd25519Key(pub)
	if err != nil {
		return chain{}, err
	}
	c := chain{userID: uuidOf(pub), priv: priv, pin: pin}
	payload, err := jcs.Marshal(policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: c.userID, ChainSeq: 0, NewKey: pin.Ref("root"),
		NoiseKey: raw(make([]byte, 32)), Label: "root",
	})
	if err != nil {
		return chain{}, err
	}
	if c.link, err = c.signed(payload); err != nil {
		return chain{}, err
	}
	return c, nil
}

func (c chain) signed(payload []byte) (policy.Envelope, error) {
	sig, err := policy.SignEd25519(c.pin, c.priv, payload)
	if err != nil {
		return policy.Envelope{}, err
	}
	return policy.NewEnvelope(payload, sig), nil
}

// machineLink is the root's next chain entry: the machine key with its Noise key (PROTOCOL.md 12.1a).
func (c chain) machineLink(machinePub, noise []byte) (policy.DeviceLink, error) {
	rootPayload, err := policy.DecodeBase64URL(c.link.Payload)
	if err != nil {
		return policy.DeviceLink{}, err
	}
	machine, err := policy.NewEd25519Key(machinePub)
	if err != nil {
		return policy.DeviceLink{}, err
	}
	return policy.DeviceLink{
		Type: policy.TypeDeviceLink, UserID: c.userID, ChainSeq: 1, PrevHash: policy.HashBase64URL(rootPayload),
		NewKey: machine.Ref("machine"), NoiseKey: raw(noise), Label: "machine", Kind: policy.KindMachine,
	}, nil
}

func raw(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// uuidOf derives a version-4-shaped UUID from a public key.
func uuidOf(pub []byte) string {
	h := hex.EncodeToString(pub[:16])
	return h[0:8] + "-" + h[8:12] + "-4" + h[13:16] + "-8" + h[17:20] + "-" + h[20:32]
}
