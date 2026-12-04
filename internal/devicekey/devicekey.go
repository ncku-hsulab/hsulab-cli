// Package devicekey holds the CLI's own device key: an Ed25519 signing key and an X25519 Noise key
// that never leave this computer. Enrollment (machinecmd) and sign-in (authcmd, CONNECT-BRIDGE D6)
// share it. The key is kept in the OS keychain when it works, otherwise in a 0600 file.
package devicekey

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/automation"
	"github.com/ncku-hsulab/hsulab-cli/internal/config"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

// Key is the CLI's own Ed25519 signing key and X25519 Noise key. The private keys never leave this
// computer.
type Key struct {
	ed ed25519.PrivateKey
	x  *ecdh.PrivateKey
}

type keyRecord struct {
	Version int    `json:"version"`
	Ed      []byte `json:"ed25519Seed"`
	X       []byte `json:"x25519Private"`
}

const keyringService = "hsulab-connect-device-key"

// useKeychain reports whether the key may live in the OS keychain: not with HSULAB_CREDENTIAL_STORE=file, and never
// for the automation account, whose key is a file under the settings directory.
func useKeychain() bool {
	return os.Getenv("HSULAB_CREDENTIAL_STORE") != "file" && !automation.Requested()
}

// Load returns the CLI device key, creating it on first use. The keychain is used when
// it works; the file fallback follows the same rules as the Portal credentials.
func Load(portal string) (*Key, error) {
	if useKeychain() {
		secret, err := keyring.Get(keyringService, portal)
		switch {
		case err == nil:
			return decode([]byte(secret))
		case errors.Is(err, keyring.ErrNotFound):
			k, data, err := generate()
			if err != nil {
				return nil, err
			}
			if err := keyring.Set(keyringService, portal, string(data)); err == nil {
				return k, nil
			}
			// keychain refused the write: fall back to the file below
		}
	}
	dir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "device-key.json")
	if data, err := os.ReadFile(path); err == nil {
		return decode(data)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, data, err := generate()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

func generate() (*Key, []byte, error) {
	id, err := keys.Generate()
	if err != nil {
		return nil, nil, err
	}
	rec := keyRecord{Version: 1, Ed: id.Ed25519Private.Seed(), X: id.X25519Private.Bytes()}
	data, err := json.Marshal(rec)
	if err != nil {
		return nil, nil, err
	}
	return &Key{ed: id.Ed25519Private, x: id.X25519Private}, data, nil
}

func decode(data []byte) (*Key, error) {
	var rec keyRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("decode device key: %w", err)
	}
	if len(rec.Ed) != ed25519.SeedSize {
		return nil, errors.New("device key has an unsupported format")
	}
	x, err := ecdh.X25519().NewPrivateKey(rec.X)
	if err != nil {
		return nil, fmt.Errorf("decode device key: %w", err)
	}
	return &Key{ed: ed25519.NewKeyFromSeed(rec.Ed), x: x}, nil
}

// Pinned returns the signing key as a verifier pins it.
func (k *Key) Pinned() (policy.PinnedKey, error) {
	return policy.NewEd25519Key(k.ed.Public().(ed25519.PublicKey))
}

// KeyID is the device key's ID, the issuer of join tokens and grant requests.
func (k *Key) KeyID() string {
	return policy.KeyIDFor(k.ed.Public().(ed25519.PublicKey))
}

// Sign canonicalizes doc (JCS), signs it with the device key and returns the envelope, checked
// against its own key.
func (k *Key) Sign(doc any) (policy.Envelope, error) {
	payload, err := jcs.Marshal(doc)
	if err != nil {
		return policy.Envelope{}, err
	}
	pinned, err := k.Pinned()
	if err != nil {
		return policy.Envelope{}, err
	}
	sig, err := policy.SignEd25519(pinned, k.ed, payload)
	if err != nil {
		return policy.Envelope{}, err
	}
	env := policy.NewEnvelope(payload, sig)
	if _, err := (policy.Verifier{}).VerifyEnvelope(env, []policy.PinnedKey{pinned}); err != nil {
		return policy.Envelope{}, fmt.Errorf("own signature does not verify: %w", err)
	}
	return env, nil
}

// SignBytes signs payload bytes that are already canonical (a signing request's payload) and returns the
// signature object.
func (k *Key) SignBytes(payload []byte) (policy.Signature, error) {
	pinned, err := k.Pinned()
	if err != nil {
		return policy.Signature{}, err
	}
	return policy.SignEd25519(pinned, k.ed, payload)
}

// Ed25519Public returns the signing public key.
func (k *Key) Ed25519Public() ed25519.PublicKey { return k.ed.Public().(ed25519.PublicKey) }

// X25519Public returns the Noise static public key (raw 32 bytes).
func (k *Key) X25519Public() []byte { return k.x.PublicKey().Bytes() }

// Identity is this computer's device identity for the relay and for Noise: the Ed25519 and X25519
// key pairs and the TLS client certificate the relay pins. The CLI uses it for direct SSH tunnels
// without the daemon.
type Identity struct {
	Ed25519Public  ed25519.PublicKey
	Ed25519Private ed25519.PrivateKey
	X25519Public   []byte
	X25519Private  []byte
	// TLSCertificate is the self-signed client certificate for the Ed25519 key (keys.TLSCertificate).
	TLSCertificate tls.Certificate
}

// Identity returns the device identity, with a TLS client certificate valid from now.
func (k *Key) Identity(now time.Time) (Identity, error) {
	machine := &keys.Identity{Ed25519Private: k.ed, X25519Private: k.x}
	cert, err := keys.TLSCertificate(machine, now)
	if err != nil {
		return Identity{}, fmt.Errorf("device certificate: %w", err)
	}
	return Identity{
		Ed25519Public:  k.Ed25519Public(),
		Ed25519Private: k.ed,
		X25519Public:   k.X25519Public(),
		X25519Private:  k.x.Bytes(),
		TLSCertificate: cert,
	}, nil
}

// New returns a fresh device key that is not stored anywhere yet. A chain reset signs its new root with it and
// stores it with Replace only after Connect accepted the root, so a refused reset keeps the old key.
func New() (*Key, error) {
	k, _, err := generate()
	return k, err
}

// Replace stores k as the CLI device key for portal, in the same place Load reads it from.
func Replace(portal string, k *Key) error {
	data, err := json.Marshal(keyRecord{Version: 1, Ed: k.ed.Seed(), X: k.x.Bytes()})
	if err != nil {
		return err
	}
	if useKeychain() {
		if err := keyring.Set(keyringService, portal, string(data)); err == nil {
			return nil
		}
		// The keychain refused the write: the file below takes over, and the old keychain entry must not shadow it.
		if err := keyring.Delete(keyringService, portal); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return fmt.Errorf("remove the old device key from the keychain: %w", err)
		}
	}
	dir, err := config.Dir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "device-key.json"), data, 0o600)
}
