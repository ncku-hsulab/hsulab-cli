package sshcmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// fakeRemote answers the SSH calls from fixed data and records what was asked.
type fakeRemote struct {
	machine    Machine
	refuse     error
	signedFor  []string
	validFor   time.Duration
	resolveErr error
	hostKeys   []byte
}

func (f *fakeRemote) Resolve(context.Context, string) (Machine, error) {
	if f.resolveErr != nil {
		return Machine{}, f.resolveErr
	}
	return f.machine, nil
}

func (f *fakeRemote) HostKeys(context.Context, string) ([]byte, error) {
	if f.hostKeys == nil {
		return nil, errors.New("no host keys")
	}
	return f.hostKeys, nil
}

func (f *fakeRemote) Chain(context.Context, string) (string, []policy.Envelope, error) {
	return "", nil, errors.New("not used")
}

// SignCert issues a real OpenSSH user certificate, so the stored file parses the way ssh reads it.
func (f *fakeRemote) SignCert(_ context.Context, machineID, publicKey string) (Certificate, error) {
	if f.refuse != nil {
		return Certificate{}, f.refuse
	}
	f.signedFor = append(f.signedFor, machineID)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return Certificate{}, err
	}
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Certificate{}, err
	}
	signer, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		return Certificate{}, err
	}
	valid := f.validFor
	if valid == 0 {
		valid = 8 * time.Hour
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key: pub, CertType: ssh.UserCert, KeyId: "test", ValidPrincipals: []string{"alice"},
		ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(valid).Unix()),
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return Certificate{}, err
	}
	validBefore := time.Unix(int64(cert.ValidBefore), 0)
	return Certificate{Line: string(ssh.MarshalAuthorizedKey(cert)), ValidBefore: validBefore}, nil
}

func TestEnsureIssuesAndKeepsACertificate(t *testing.T) {
	home := t.TempDir()
	keys := Keys{Dir: filepath.Join(home, ".config", "hsulab", "ssh")}
	r := &fakeRemote{machine: Machine{ID: machineID, Name: "gpu1", GrantID: "owner", PortalCert: true}}
	now := time.Now()

	outcome, err := Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", now)
	if err != nil || outcome != OutcomeIssued {
		t.Fatalf("first ensure = %q, %v", outcome, err)
	}
	if _, ok, err := keys.Load(); err != nil || !ok {
		t.Fatalf("key not stored: %v", err)
	}
	if c := keys.StoredCert(); c == nil || c.CertType != ssh.UserCert {
		t.Fatal("certificate not stored")
	}

	// A certificate with plenty of time left is kept; Connect is not asked again.
	outcome, err = Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", now)
	if err != nil || outcome != OutcomeKept || len(r.signedFor) != 1 {
		t.Fatalf("second ensure = %q, %v (asked %d times)", outcome, err, len(r.signedFor))
	}

	// Near expiry it is renewed with the same key.
	later := now.Add(8*time.Hour - 10*time.Minute)
	outcome, err = Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", later)
	if err != nil || outcome != OutcomeIssued || len(r.signedFor) != 2 {
		t.Fatalf("renew = %q, %v", outcome, err)
	}
}

func TestEnsureDoesNothingWhenNotOffered(t *testing.T) {
	home := t.TempDir()
	keys := Keys{Dir: filepath.Join(home, ".config", "hsulab", "ssh")}
	r := &fakeRemote{machine: Machine{ID: machineID, Name: "gpu1", GrantID: "owner", PortalCert: true}, refuse: &Refusal{Status: 403, Code: "http_403"}}
	outcome, err := Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", time.Now())
	if err != nil || outcome != OutcomeNotOffered {
		t.Fatalf("refused = %q, %v", outcome, err)
	}
	// No key or certificate is written for a machine without Portal-certificate login.
	if _, err := os.Stat(keys.PrivatePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private key written for a refused machine: %v", err)
	}
	if _, err := os.Stat(keys.CertPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("certificate written for a refused machine")
	}
}

func TestEnsureIgnoresHostsOutsideHsulab(t *testing.T) {
	keys := Keys{Dir: t.TempDir()}
	r := &fakeRemote{}
	outcome, err := Ensure(context.Background(), r, keys, "example.com", time.Now())
	if err != nil || outcome != OutcomeNotOffered || len(r.signedFor) != 0 {
		t.Fatalf("foreign host = %q, %v", outcome, err)
	}
}

// With portalCert off in the signed policy, ensure asks Connect for nothing: no certificate request, no key.
func TestEnsureSkipsWhenPortalCertOff(t *testing.T) {
	machineID := "00000000-0000-4000-8000-000000000001"
	r := &fakeRemote{machine: Machine{ID: machineID, Name: "gpu1", GrantID: "owner", PortalCert: false}}
	keys := Keys{Dir: t.TempDir()}
	out, err := Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", time.Now())
	if err != nil || out != OutcomeNotOffered {
		t.Fatalf("ensure = %q, %v", out, err)
	}
	if len(r.signedFor) != 0 {
		t.Fatalf("a certificate was requested although portalCert is off")
	}
}

// A Connect rate limit is a silent fallback: no key, no certificate, no error for the terminal.
func TestEnsureRateLimitedFallsBackSilently(t *testing.T) {
	keys := Keys{Dir: t.TempDir()}
	r := &fakeRemote{resolveErr: &RateLimited{Status: 429}}
	out, err := Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", time.Now())
	if err != nil || out != OutcomeRateLimited {
		t.Fatalf("resolve 429 = %q, %v", out, err)
	}
	r = &fakeRemote{machine: Machine{ID: machineID, Name: "gpu1", GrantID: "owner", PortalCert: true}, refuse: &RateLimited{Status: 429}}
	out, err = Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", time.Now())
	if err != nil || out != OutcomeRateLimited {
		t.Fatalf("sign 429 = %q, %v", out, err)
	}
	if _, err := os.Stat(keys.PrivatePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("key written after a rate limit")
	}
}

// Connect's stable "not offered" code is a refusal whatever the status, and 429 is a rate limit.
func TestAPIRefusalClassifiesNotOffered(t *testing.T) {
	err := apiRefusal(400, []byte(`{"code":"portal_cert_not_offered","title":"x"}`))
	if !isRefusal(err) {
		t.Fatalf("not-offered code = %v", err)
	}
	if err := apiRefusal(429, []byte(`{"code":"rate_limited"}`)); !isRateLimited(err) || isRefusal(err) {
		t.Fatalf("429 = %v", err)
	}
	if err := apiRefusal(500, []byte(`oops`)); isRefusal(err) || isRateLimited(err) || err == nil {
		t.Fatalf("500 = %v", err)
	}
}
