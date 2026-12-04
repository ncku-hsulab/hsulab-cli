package automation

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

func TestFromEnvNeedsBothVariables(t *testing.T) {
	for _, tc := range []struct {
		key, user string
		account   bool
		code      string
	}{
		{"", "", false, ""},
		{"/k.pem", "robot", true, ""},
		{"/k.pem", "", false, "automation_env_incomplete"},
		{"", "robot", false, "automation_env_incomplete"},
		{"/k.pem", "  ", false, "automation_env_incomplete"},
	} {
		t.Setenv(EnvKey, tc.key)
		t.Setenv(EnvUser, tc.user)
		account, err := FromEnv()
		var ce *clierr.Error
		switch {
		case tc.code != "":
			if !errors.As(err, &ce) || ce.Code != tc.code || ce.Exit != clierr.ExitUsage {
				t.Errorf("%q/%q: err = %v", tc.key, tc.user, err)
			}
		case err != nil:
			t.Errorf("%q/%q: %v", tc.key, tc.user, err)
		case (account != nil) != tc.account:
			t.Errorf("%q/%q: account = %+v", tc.key, tc.user, account)
		}
		if Requested() != (tc.key != "" || tc.user != "") {
			t.Errorf("%q/%q: Requested() = %v", tc.key, tc.user, Requested())
		}
	}
}

func TestKeyRoundTripAndIDs(t *testing.T) {
	key, data, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^-----BEGIN PRIVATE KEY-----\n[A-Za-z0-9+/=\n]+-----END PRIVATE KEY-----\n$`).Match(data) {
		t.Fatalf("not a PKCS#8 PEM:\n%s", data)
	}
	path := filepath.Join(t.TempDir(), "k.pem")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	read, err := (&Account{KeyPath: path, Username: "robot"}).Key()
	if err != nil {
		t.Fatal(err)
	}
	if !read.Equal(key) {
		t.Fatal("the key read back differs")
	}

	// Known vector: the all-zero public key.
	zero := make(ed25519.PublicKey, ed25519.PublicKeySize)
	if got := PublicKey(zero); got != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Errorf("PublicKey = %q", got)
	}
	if got := KeyID(zero); got != "sha256:66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925" {
		t.Errorf("KeyID = %q", got)
	}
}

func TestKeyRejectsOtherFormats(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(bad, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var ce *clierr.Error
	if _, err := (&Account{KeyPath: bad}).Key(); !errors.As(err, &ce) || ce.Code != "automation_key_invalid" {
		t.Errorf("err = %v", err)
	}
	if _, err := (&Account{KeyPath: filepath.Join(dir, "missing.pem")}).Key(); !errors.As(err, &ce) || ce.Code != "automation_key_unreadable" {
		t.Errorf("err = %v", err)
	}
}
