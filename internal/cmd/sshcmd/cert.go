package sshcmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"math"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
)

// RenewBefore is how long before expiry a certificate is renewed. Certificates last 8 hours.
const RenewBefore = 30 * time.Minute

// Keys are the user's SSH key and certificate under the managed directory (~/.config/hsulab/ssh).
type Keys struct {
	Dir string
}

// PrivatePath is the user's private key. It is kept there for the managed config to read.
func (k Keys) PrivatePath() string { return filepath.Join(k.Dir, "id_ed25519") }

// CertPath is the certificate Connect issued for the key.
func (k Keys) CertPath() string { return filepath.Join(k.Dir, "id_ed25519-cert.pub") }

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

// validBefore converts a certificate's expiry (unix seconds) to a time. A value past the range of
// time is treated as far in the future.
func validBefore(c *ssh.Certificate) time.Time {
	if c.ValidBefore > math.MaxInt64 {
		return time.Unix(math.MaxInt64, 0)
	}
	return time.Unix(int64(c.ValidBefore), 0)
}

// StoredCert returns the parsed certificate on disk, or nil when there is none or it is unreadable.
func (k Keys) StoredCert() *ssh.Certificate {
	data, err := os.ReadFile(k.CertPath())
	if err != nil {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil
	}
	return cert
}

// Outcome of Ensure.
const (
	OutcomeKept        = "kept"         // the stored certificate is still valid for long enough
	OutcomeIssued      = "issued"       // a new certificate was written
	OutcomeNotOffered  = "not_offered"  // Connect does not offer Portal-certificate login here
	OutcomeRateLimited = "rate_limited" // Connect answered 429; ssh falls back to the normal keys
)

// Ensure gets or renews the certificate for host. When the machine does not offer Portal-certificate
// login (Connect refuses), nothing is written and the outcome is OutcomeNotOffered. The private key
// is created only when a certificate is issued, so machines without the mode leave no key behind.
func Ensure(ctx context.Context, r Remote, keys Keys, host string, now time.Time) (string, error) {
	name, ok := MachineName(host)
	if !ok {
		return OutcomeNotOffered, nil
	}
	if c := keys.StoredCert(); c != nil && validBefore(c).After(now.Add(RenewBefore)) {
		if _, have, err := keys.Load(); err == nil && have {
			return OutcomeKept, nil
		}
	}
	m, err := r.Resolve(ctx, name)
	if err != nil {
		if isRefusal(err) {
			return OutcomeNotOffered, nil
		}
		if isRateLimited(err) {
			return OutcomeRateLimited, nil
		}
		return "", err
	}
	// The signed policy says whether Portal-certificate login is on; with it off there is nothing to ask.
	if !m.PortalCert {
		return OutcomeNotOffered, nil
	}
	priv, have, err := keys.Load()
	if err != nil {
		return "", err
	}
	if !have {
		_, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", err
		}
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		return "", err
	}
	cert, err := r.SignCert(ctx, m.ID, string(ssh.MarshalAuthorizedKey(pub)))
	if err != nil {
		if isRefusal(err) {
			return OutcomeNotOffered, nil
		}
		if isRateLimited(err) {
			return OutcomeRateLimited, nil
		}
		return "", err
	}
	if !have {
		if err := keys.Save(priv); err != nil {
			return "", err
		}
	}
	if err := WriteFileAtomic(keys.CertPath(), []byte(cert.Line+"\n"), 0o644); err != nil {
		return "", err
	}
	return OutcomeIssued, nil
}
