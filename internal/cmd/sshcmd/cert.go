package sshcmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// RenewBefore is how long before expiry a certificate is renewed. Certificates last one hour (PROTOCOL.md 12.1c).
const RenewBefore = 30 * time.Minute

// Keys are the user's SSH key and certificate under the managed directory (~/.config/hsulab/ssh).
type Keys struct {
	Dir string
	// Device is this computer's device key ID ("" without one). Certificates are bound to it: Connect names it in the
	// key ID, and the machine accepts the certificate only through a tunnel this device opened.
	Device string
}

// PrivatePath is the user's private key. It is kept there for the managed config to read.
func (k Keys) PrivatePath() string { return filepath.Join(k.Dir, "id_ed25519") }

// CertPath is where 0.1.19 kept one certificate for every machine. Uninstall still removes it.
func (k Keys) CertPath() string { return filepath.Join(k.Dir, "id_ed25519-cert.pub") }

// CertDir holds one certificate per machine: each carries that machine's grant and accounts.
func (k Keys) CertDir() string { return filepath.Join(k.Dir, "certs") }

// CertPathFor is the certificate for one SSH host and login. The managed block names it with ssh's %h and %r
// tokens, so the file name is the host and login as ssh sees them. An empty account is the one-file-per-host name
// that blocks written before the login was part of it still read.
func (k Keys) CertPathFor(host, account string) string {
	if account == "" {
		return filepath.Join(k.CertDir(), host+"-cert.pub")
	}
	return filepath.Join(k.CertDir(), host+"-"+account+"-cert.pub")
}

// Load reads the stored private key. ok is false when there is none yet.
func (k Keys) Load() (ed25519.PrivateKey, bool, error) {
	data, err := os.ReadFile(k.PrivatePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	raw, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		return nil, false, err
	}
	priv, ok := raw.(*ed25519.PrivateKey)
	if !ok {
		return nil, false, errors.New("ssh key is not Ed25519")
	}
	return *priv, true, nil
}

// Save writes the private key (0600) and its public line.
func (k Keys) Save(priv ed25519.PrivateKey) error {
	block, err := ssh.MarshalPrivateKey(priv, "hsulab")
	if err != nil {
		return err
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return err
	}
	if err := WriteFileAtomic(k.PrivatePath(), pem.EncodeToMemory(block), 0o600); err != nil {
		return err
	}
	return WriteFileAtomic(k.PrivatePath()+".pub", ssh.MarshalAuthorizedKey(pub), 0o644)
}

// EnsureKey creates the key when there is none. It reports whether it created one.
func (k Keys) EnsureKey() (bool, error) {
	_, have, err := k.Load()
	if err != nil || have {
		return false, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err
	}
	return true, k.Save(priv)
}

// validBefore converts a certificate's expiry (unix seconds) to a time. A value past the range of
// time is treated as far in the future.
func validBefore(c *ssh.Certificate) time.Time {
	if c.ValidBefore > math.MaxInt64 {
		return time.Unix(math.MaxInt64, 0)
	}
	return time.Unix(int64(c.ValidBefore), 0)
}

// StoredCert returns the parsed certificate for host when it exists, belongs to the stored key and to this
// device (its key ID ends in Device), and is valid at now; otherwise nil.
func (k Keys) StoredCert(host, account string, now time.Time) *ssh.Certificate {
	return k.storedCertAt(k.CertPathFor(host, account), account, now)
}

// storedCertAt is StoredCert for one file. A certificate stored for an account must carry exactly that login.
func (k Keys) storedCertAt(path, account string, now time.Time) *ssh.Certificate {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok || !now.Before(validBefore(cert)) || k.Device == "" || !strings.HasSuffix(cert.KeyId, ":"+k.Device) {
		return nil
	}
	if account != "" && !slices.Equal(cert.ValidPrincipals, []string{account}) {
		return nil
	}
	priv, have, err := k.Load()
	if err != nil || !have {
		return nil
	}
	own, err := ssh.NewPublicKey(priv.Public())
	if err != nil || !bytes.Equal(own.Marshal(), cert.Key.Marshal()) {
		return nil
	}
	return cert
}

// Outcome of Ensure.
const (
	OutcomeKept        = "kept"         // the stored certificate is still valid for long enough
	OutcomeIssued      = "issued"       // a new certificate was written
	OutcomeNotOffered  = "not_offered"  // no certificate for this person here; Code says why
	OutcomeRateLimited = "rate_limited" // Connect answered 429; ssh falls back to the normal keys
)

// CertResult is what Ensure did. Code is the reason when no certificate was issued (Connect's problem
// code, or portal_cert_off when the signed policy does not offer certificates). Principals are the
// accounts the certificate allows.
type CertResult struct {
	Outcome     string
	Code        string
	Principals  []string
	ValidBefore time.Time
}

// Usable reports whether a valid certificate is on disk after Ensure.
func (r CertResult) Usable() bool { return r.Outcome == OutcomeKept || r.Outcome == OutcomeIssued }

// codePortalCertOff is the reason when the signed policy (or a reduction) turns certificate login off.
const codePortalCertOff = "portal_cert_off"

// codeDeviceNotReady is the reason when this computer has no device key to bind a certificate to.
const codeDeviceNotReady = "device_not_ready"

// Ensure gets or renews the certificate for host. It resolves the machine first; EnsureFor takes one
// already resolved.
func Ensure(ctx context.Context, r Remote, keys Keys, host, account string, now time.Time) (CertResult, error) {
	name, ok := MachineName(host)
	if !ok {
		return CertResult{Outcome: OutcomeNotOffered}, nil
	}
	if res, ok := keptCert(keys, host, account, now); ok {
		return res, nil
	}
	m, err := r.Resolve(ctx, name)
	if err != nil {
		return refusedCert(err)
	}
	return EnsureFor(ctx, r, keys, m, host, account, now)
}

// keptCert returns the stored certificate when it stays valid past the renewal margin.
func keptCert(keys Keys, host, account string, now time.Time) (CertResult, bool) {
	c := keys.StoredCert(host, account, now)
	if c == nil || !validBefore(c).After(now.Add(RenewBefore)) {
		return CertResult{}, false
	}
	return CertResult{Outcome: OutcomeKept, Principals: c.ValidPrincipals, ValidBefore: validBefore(c)}, true
}

// refusedCert turns a Connect refusal or rate limit into an outcome; other errors stay errors.
func refusedCert(err error) (CertResult, error) {
	if isRateLimited(err) {
		return CertResult{Outcome: OutcomeRateLimited}, nil
	}
	if code := refusalCode(err); code != "" {
		return CertResult{Outcome: OutcomeNotOffered, Code: code}, nil
	}
	return CertResult{}, err
}

// EnsureFor gets or renews the certificate for host on the resolved machine m. When Connect does not
// issue one (certificates off, no account mapped to the person, no SSH access), nothing is written and
// the result says why. The key is created when a certificate is issued and none exists yet.
//
// account is the login ssh asks for (%r). With it, the certificate carries that one login, from the first source that
// allows it (owner, a share, the administrators), and is stored under host and account (PROTOCOL.md 12.28).
func EnsureFor(ctx context.Context, r Remote, keys Keys, m Machine, host, account string, now time.Time) (CertResult, error) {
	if account != "" && !policy.ValidAccount(account) {
		return CertResult{Outcome: OutcomeNotOffered, Code: "account_invalid"}, nil
	}
	if res, ok := keptCert(keys, host, account, now); ok {
		return res, nil
	}
	// The signed policy says whether Portal-certificate login is on; with it off there is nothing to ask.
	if !m.PortalCertOn() {
		return CertResult{Outcome: OutcomeNotOffered, Code: codePortalCertOff}, nil
	}
	// A certificate is bound to the device whose tunnel carries it: without a device key there is none to bind.
	if keys.Device == "" {
		return CertResult{Outcome: OutcomeNotOffered, Code: codeDeviceNotReady}, nil
	}
	priv, have, err := keys.Load()
	if err != nil {
		return CertResult{}, err
	}
	if !have {
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return CertResult{}, err
		}
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return CertResult{}, err
	}
	cert, err := r.SignCert(ctx, m.ID, string(ssh.MarshalAuthorizedKey(pub)), keys.Device, account)
	if err != nil {
		return refusedCert(err)
	}
	if !have {
		if err := keys.Save(priv); err != nil {
			return CertResult{}, err
		}
	}
	if err := WriteFileAtomic(keys.CertPathFor(host, account), []byte(strings.TrimSpace(cert.Line)+"\n"), 0o644); err != nil {
		return CertResult{}, err
	}
	res := CertResult{Outcome: OutcomeIssued, Principals: cert.Principals, ValidBefore: cert.ValidBefore}
	if c := keys.StoredCert(host, account, now); c != nil {
		res.Principals, res.ValidBefore = c.ValidPrincipals, validBefore(c)
	}
	return res, nil
}

// CertSource is the source a Connect certificate was issued from: the middle of its key ID
// (userId:source:deviceKeyId), "owner", "admin" or a grant ID. Empty for another format.
func CertSource(keyID string) string {
	parts := strings.SplitN(keyID, ":", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return parts[1]
}
