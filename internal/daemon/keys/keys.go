// Package keys manages the machine identity of hsulabd: an Ed25519 signing key (the machine
// key, used for mTLS, grant notices and host-key documents) and an X25519 static key for the
// Noise handshakes (design section 4.5, protocol decision Q4).
//
// Storage is behind Backend. The file backend keeps the private keys in a 0600 root-only file
// (ProgramData with an administrators-only ACL on Windows). A TPM backend is planned; see
// TPMBackend.
package keys

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// Identity is the machine's key material. Private keys never leave the process except through
// the Backend that stores them.
type Identity struct {
	Ed25519Private ed25519.PrivateKey
	X25519Private  *ecdh.PrivateKey
}

// Ed25519Public returns the public machine key.
func (id *Identity) Ed25519Public() ed25519.PublicKey {
	return id.Ed25519Private.Public().(ed25519.PublicKey)
}

// X25519Public returns the static Noise key (raw 32 bytes).
func (id *Identity) X25519Public() []byte {
	return id.X25519Private.PublicKey().Bytes()
}

// KeyID is the machine key ID: "sha256:" + hex(SHA-256(raw public key)).
func (id *Identity) KeyID() string {
	return policy.KeyIDFor(id.Ed25519Public())
}

// PinnedKey is the machine key as a verifier pins it.
func (id *Identity) PinnedKey() (policy.PinnedKey, error) {
	return policy.NewEd25519Key(id.Ed25519Public())
}

// Capability tells callers where the key lives and whether it is hardware-bound.
type Capability struct {
	Backend     string `json:"backend"`
	HardwareKey bool   `json:"hardwareKey"`
}

// Backend stores the machine identity.
type Backend interface {
	// Load returns the stored identity, or ErrNotFound when none exists yet.
	Load() (*Identity, error)
	// Create generates and stores a new identity. It fails if one already exists.
	Create() (*Identity, error)
	// Capability describes the backend.
	Capability() Capability
}

// ErrNotFound means no identity is stored.
var ErrNotFound = errors.New("no machine key stored")

// ErrExists means an identity already exists and must not be replaced silently.
var ErrExists = errors.New("machine key already exists")

// Ensure returns the stored identity, creating one on first use.
func Ensure(b Backend) (*Identity, bool, error) {
	id, err := b.Load()
	if err == nil {
		return id, false, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, false, err
	}
	id, err = b.Create()
	if err != nil {
		return nil, false, err
	}
	return id, true, nil
}

// Generate creates a fresh identity in memory.
func Generate() (*Identity, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{Ed25519Private: priv, X25519Private: x}, nil
}

// TPMBackend is where a hardware-bound key will live. TODO(S5+): TPM 2.0 (NCrypt on Windows,
// /dev/tpmrm0 on Linux, Secure Enclave is not available for root daemons on macOS). It reports
// HardwareKey false until implemented, so the dashboard shows the file-backed state.
const TPMBackend = "tpm (not implemented)"

// fileRecord is the on-disk layout. Seeds are base64 raw bytes.
type fileRecord struct {
	Version     int    `json:"version"`
	Ed25519Seed []byte `json:"ed25519Seed"`
	X25519Priv  []byte `json:"x25519Private"`
}

// FileBackend stores the identity in one file. Path is the machine key file; Check, when set,
// validates the file's permissions (root-only on Unix, ACL on Windows) before it is read.
type FileBackend struct {
	Path string
	// Secure is called after the file is written to restrict its access (Windows ACL). It may be nil.
	Secure func(path string) error
	// CheckMode rejects files readable by group or others on Unix. Disabled in Windows tests.
	CheckMode bool
}

// Capability reports the file backend.
func (f *FileBackend) Capability() Capability {
	return Capability{Backend: "file:" + f.Path, HardwareKey: false}
}

// Load reads and validates the stored identity.
func (f *FileBackend) Load() (*Identity, error) {
	info, err := os.Stat(f.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if f.CheckMode && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by other users (mode %o); fix it to 0600", f.Path, info.Mode().Perm())
	}
	data, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, err
	}
	var rec fileRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("decode %s: %w", f.Path, err)
	}
	if rec.Version != 1 || len(rec.Ed25519Seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s has an unsupported key format", f.Path)
	}
	x, err := ecdh.X25519().NewPrivateKey(rec.X25519Priv)
	if err != nil {
		return nil, fmt.Errorf("decode X25519 key: %w", err)
	}
	priv := ed25519.NewKeyFromSeed(rec.Ed25519Seed)
	return &Identity{Ed25519Private: priv, X25519Private: x}, nil
}

// Create writes a new identity exclusively, so an existing key is never overwritten.
func (f *FileBackend) Create() (*Identity, error) {
	id, err := Generate()
	if err != nil {
		return nil, err
	}
	rec := fileRecord{Version: 1, Ed25519Seed: id.Ed25519Private.Seed(), X25519Priv: id.X25519Private.Bytes()}
	data, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(f.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil, ErrExists
	}
	if err != nil {
		return nil, err
	}
	_, werr := file.Write(data)
	cerr := file.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(f.Path)
		return nil, errors.Join(werr, cerr)
	}
	if f.Secure != nil {
		if err := f.Secure(f.Path); err != nil {
			_ = os.Remove(f.Path)
			return nil, err
		}
	}
	return id, nil
}

// TLSCertificate builds the self-signed client certificate used for mTLS on the relay. The
// relay pins the machine's public key, so the certificate's own validity is only a formality.
func TLSCertificate(id *Identity, now time.Time) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: id.KeyID()},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, id.Ed25519Public(), id.Ed25519Private)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: id.Ed25519Private}, nil
}

// TLSConfig returns the client TLS configuration for the relay: the machine certificate and
// the hsulab-connect/1 ALPN. Server verification uses the relay's public certificate chain.
func TLSConfig(id *Identity, now time.Time) (*tls.Config, error) {
	cert, err := TLSCertificate(id, now)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{transport.ALPN},
	}, nil
}
