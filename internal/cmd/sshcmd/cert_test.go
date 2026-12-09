package sshcmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// fakeRemote answers the SSH calls from fixed data and records what was asked.
type fakeRemote struct {
	machine Machine
	refuse  error
	// allowed are the accounts Connect issues on request (nil: alice and root).
	allowed    []string
	signedFor  []string
	validFor   time.Duration
	resolveErr error
	hostKeys   []byte
	// hostKeysErr is returned when there is no document (default: a non-refusal error).
	hostKeysErr error
	// chained is true when the device key has a chain Connect knows.
	chained bool
}

func (f *fakeRemote) Resolve(context.Context, string) (Machine, error) {
	if f.resolveErr != nil {
		return Machine{}, f.resolveErr
	}
	return f.machine, nil
}

func (f *fakeRemote) List(context.Context) ([]MachineRef, error) {
	if f.resolveErr != nil {
		return nil, f.resolveErr
	}
	return []MachineRef{{Name: f.machine.Name, CanSSH: f.machine.CanSSH}}, nil
}

func (f *fakeRemote) HostKeys(context.Context, string) ([]byte, error) {
	if f.hostKeys == nil {
		if f.hostKeysErr != nil {
			return nil, f.hostKeysErr
		}
		return nil, errors.New("no host keys")
	}
	return f.hostKeys, nil
}

func (f *fakeRemote) Chain(context.Context, string) (string, []policy.Envelope, error) {
	if f.chained {
		return "user", []policy.Envelope{{}}, nil
	}
	return "", nil, errors.New("device_key_not_found")
}

// SignCert issues a real OpenSSH user certificate, so the stored file parses the way ssh reads it.
func (f *fakeRemote) SignCert(_ context.Context, machineID, publicKey, deviceKeyID, account string) (Certificate, error) {
	if f.refuse != nil {
		return Certificate{}, f.refuse
	}
	allowed := f.allowed
	if allowed == nil {
		allowed = []string{"alice", "root"}
	}
	if account != "" && !slices.Contains(allowed, account) {
		return Certificate{}, &Refusal{Status: 403, Code: "ssh_account_not_granted"}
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
		valid = time.Hour
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key: pub, CertType: ssh.UserCert, KeyId: "user:owner:" + deviceKeyID, ValidPrincipals: principalsFor(account),
		ValidAfter: uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(valid).Unix()),
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return Certificate{}, err
	}
	validBefore := time.Unix(int64(cert.ValidBefore), 0)
	return Certificate{Line: string(ssh.MarshalAuthorizedKey(cert)), ValidBefore: validBefore, Principals: cert.ValidPrincipals}, nil
}

func TestEnsureIssuesAndKeepsACertificate(t *testing.T) {
	home := t.TempDir()
	keys := Keys{Device: testDeviceKey, Dir: filepath.Join(home, ".config", "hsulab", "ssh")}
	r := &fakeRemote{machine: Machine{ID: machineID, Name: "gpu1", GrantID: "owner", PortalCert: true, SSHEnabled: true}}
	now := time.Now()

	res, err := Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", "alice", now)
	if err != nil || res.Outcome != OutcomeIssued || len(res.Principals) != 1 || res.Principals[0] != "alice" {
		t.Fatalf("first ensure = %+v, %v", res, err)
	}
	if _, ok, err := keys.Load(); err != nil || !ok {
		t.Fatalf("key not stored: %v", err)
	}
	if c := keys.StoredCert("gpu1.ssh.hsulab.internal", "alice", now); c == nil || c.CertType != ssh.UserCert {
		t.Fatal("certificate not stored")
	}
	// Each machine has its own certificate: another host has none yet.
	if keys.StoredCert("gpu2.ssh.hsulab.internal", "alice", now) != nil {
		t.Fatal("a certificate of gpu1 counts for gpu2")
	}

	// A certificate with plenty of time left is kept; Connect is not asked again.
	res, err = Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", "alice", now)
	if err != nil || res.Outcome != OutcomeKept || len(r.signedFor) != 1 {
		t.Fatalf("second ensure = %+v, %v (asked %d times)", res, err, len(r.signedFor))
	}

	// Near expiry it is renewed with the same key.
	later := now.Add(8*time.Hour - 10*time.Minute)
	res, err = Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", "alice", later)
	if err != nil || res.Outcome != OutcomeIssued || len(r.signedFor) != 2 {
		t.Fatalf("renew = %+v, %v", res, err)
	}
}

func TestEnsureDoesNothingWhenNotOffered(t *testing.T) {
	home := t.TempDir()
	keys := Keys{Device: testDeviceKey, Dir: filepath.Join(home, ".config", "hsulab", "ssh")}
	r := &fakeRemote{machine: Machine{ID: machineID, Name: "gpu1", GrantID: "owner", PortalCert: true, SSHEnabled: true}, refuse: &Refusal{Status: 422, Code: "no_principals"}}
	res, err := Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", "alice", time.Now())
	if err != nil || res.Outcome != OutcomeNotOffered || res.Code != "no_principals" || res.Usable() {
		t.Fatalf("refused = %+v, %v", res, err)
	}
	// No key or certificate is written for a machine without Portal-certificate login.
	if _, err := os.Stat(keys.PrivatePath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private key written for a refused machine: %v", err)
	}
	if _, err := os.Stat(keys.CertPathFor("gpu1.ssh.hsulab.internal", "")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("certificate written for a refused machine")
	}
}

func TestEnsureIgnoresHostsOutsideHsulab(t *testing.T) {
	keys := Keys{Device: testDeviceKey, Dir: t.TempDir()}
	r := &fakeRemote{}
	res, err := Ensure(context.Background(), r, keys, "example.com", "alice", time.Now())
	if err != nil || res.Outcome != OutcomeNotOffered || len(r.signedFor) != 0 {
		t.Fatalf("foreign host = %+v, %v", res, err)
	}
}

// With portalCert off in the signed policy, ensure asks Connect for nothing: no certificate request, no key.
func TestEnsureSkipsWhenPortalCertOff(t *testing.T) {
	machineID := "00000000-0000-4000-8000-000000000001"
	r := &fakeRemote{machine: Machine{ID: machineID, Name: "gpu1", GrantID: "owner", PortalCert: false}}
	keys := Keys{Device: testDeviceKey, Dir: t.TempDir()}
	out, err := Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", "alice", time.Now())
	if err != nil || out.Outcome != OutcomeNotOffered || out.Code != codePortalCertOff {
		t.Fatalf("ensure = %+v, %v", out, err)
	}
	if len(r.signedFor) != 0 {
		t.Fatalf("a certificate was requested although portalCert is off")
	}
}

// A Connect rate limit is a silent fallback: no key, no certificate, no error for the terminal.
func TestEnsureRateLimitedFallsBackSilently(t *testing.T) {
	keys := Keys{Device: testDeviceKey, Dir: t.TempDir()}
	r := &fakeRemote{resolveErr: &RateLimited{Status: 429}}
	out, err := Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", "alice", time.Now())
	if err != nil || out.Outcome != OutcomeRateLimited {
		t.Fatalf("resolve 429 = %+v, %v", out, err)
	}
	r = &fakeRemote{machine: Machine{ID: machineID, Name: "gpu1", GrantID: "owner", PortalCert: true, SSHEnabled: true}, refuse: &RateLimited{Status: 429}}
	out, err = Ensure(context.Background(), r, keys, "gpu1.ssh.hsulab.internal", "alice", time.Now())
	if err != nil || out.Outcome != OutcomeRateLimited {
		t.Fatalf("sign 429 = %+v, %v", out, err)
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
	// Connect's problem code is kept, so the preflight can say what is wrong.
	if code := refusalCode(apiRefusal(422, []byte(`{"code":"no_principals"}`))); code != "no_principals" {
		t.Fatalf("422 code = %q", code)
	}
	if code := refusalCode(apiRefusal(404, []byte(`{}`))); code != "http_404" {
		t.Fatalf("404 without a code = %q", code)
	}
	if code := refusalCode(apiRefusal(401, []byte(`{"code":"unauthorized"}`))); code != codeSignedOut {
		t.Fatalf("401 = %q", code)
	}
}

// principalsFor is what Connect issues: the one account asked for, else the default.
func principalsFor(account string) []string {
	if account != "" {
		return []string{account}
	}
	return []string{"alice"}
}

// TestEnsureKeepsOneCertificatePerLogin (PROTOCOL.md 12.28): ssh's %r picks the certificate. Each login gets its own
// file carrying that one account, so a root login and an alice login on one machine never share or replace a file.
func TestEnsureKeepsOneCertificatePerLogin(t *testing.T) {
	home := t.TempDir()
	keys := Keys{Device: testDeviceKey, Dir: filepath.Join(home, ".config", "hsulab", "ssh")}
	r := &fakeRemote{machine: Machine{ID: machineID, Name: "gpu1", GrantID: "owner", PortalCert: true, SSHEnabled: true}}
	now := time.Now()
	const host = "gpu1.ssh.hsulab.internal"
	for _, login := range []string{"root", "alice", "root"} {
		res, err := Ensure(context.Background(), r, keys, host, login, now)
		if err != nil || !res.Usable() || !slices.Equal(res.Principals, []string{login}) {
			t.Fatalf("%s: %+v, %v", login, res, err)
		}
	}
	if len(r.signedFor) != 2 {
		t.Fatalf("signed %d certificates, want one per login", len(r.signedFor))
	}
	if keys.StoredCert(host, "root", now) == nil || keys.StoredCert(host, "alice", now) == nil {
		t.Fatal("a login's certificate is missing")
	}
	if _, err := os.Stat(keys.CertPathFor(host, "")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a per-login request wrote the per-host file")
	}
	// A file that does not carry exactly its login is not used.
	if err := os.Rename(keys.CertPathFor(host, "alice"), keys.CertPathFor(host, "bob")); err != nil {
		t.Fatal(err)
	}
	if keys.StoredCert(host, "bob", now) != nil {
		t.Fatal("alice's certificate was taken for bob")
	}
	if res, _ := Ensure(context.Background(), r, keys, host, "Root;", now); res.Usable() {
		t.Fatal("an invalid login name got a certificate")
	}
}

func TestCertSource(t *testing.T) {
	for keyID, want := range map[string]string{
		"u1:admin:sha256:abc":  "admin",
		"u1:owner:sha256:abc":  "owner",
		"u1:g-1234:sha256:abc": "g-1234",
		"nonsense":             "",
		"u1::sha256:abc":       "",
	} {
		if got := CertSource(keyID); got != want {
			t.Fatalf("%q: %q, want %q", keyID, got, want)
		}
	}
}
