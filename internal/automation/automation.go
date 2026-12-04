// Package automation holds the automation test account's key and environment: an Ed25519 key in a PKCS#8 PEM file
// that signs in without a browser (HSULAB_AUTOMATION_KEY and HSULAB_AUTOMATION_USER). With either variable set the
// CLI never touches the OS keychain: credentials and the device key are files under the settings directory.
package automation

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// Environment variables. Both are required together.
const (
	EnvKey  = "HSULAB_AUTOMATION_KEY"
	EnvUser = "HSULAB_AUTOMATION_USER"
)

var msg = i18n.Register("automation", i18n.Catalog{
	"env_incomplete":  {En: "%s and %s must be set together; %s is missing", Zh: "%s 和 %s 必須同時設定，缺少 %s"},
	"env_hint":        {En: "Set both for the automation account, or unset both to sign in normally", Zh: "自動化帳號請兩個都設定；一般登入請兩個都取消"},
	"key_unreadable":  {En: "Can't read the automation key %s", Zh: "無法讀取自動化金鑰 %s"},
	"key_invalid":     {En: "%s is not an Ed25519 private key in PKCS#8 PEM", Zh: "%s 不是 PKCS#8 PEM 格式的 Ed25519 私鑰"},
	"key_invalid_fix": {En: "Create one with: hsulab automation keygen", Zh: "可用這個指令建立：hsulab automation keygen"},
})

// Account is the automation sign-in named by the environment.
type Account struct {
	KeyPath  string
	Username string
}

// Requested reports whether either automation variable is set. The keychain is then never used, even before the
// pair is validated, so a half-configured run cannot write to the keychain.
func Requested() bool {
	return os.Getenv(EnvKey) != "" || os.Getenv(EnvUser) != ""
}

// FromEnv returns the automation account, nil when neither variable is set, or a usage error when only one is.
func FromEnv() (*Account, error) {
	key, user := os.Getenv(EnvKey), strings.TrimSpace(os.Getenv(EnvUser))
	switch {
	case key == "" && user == "":
		return nil, nil
	case key == "":
		return nil, incomplete(EnvKey)
	case user == "":
		return nil, incomplete(EnvUser)
	}
	return &Account{KeyPath: key, Username: user}, nil
}

func incomplete(missing string) error {
	return &clierr.Error{
		Exit: clierr.ExitUsage, Code: "automation_env_incomplete",
		Message: msg.T("env_incomplete", EnvKey, EnvUser, missing), Hint: msg.T("env_hint"),
	}
}

// Key reads the account's private key.
func (a *Account) Key() (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(a.KeyPath)
	if err != nil {
		return nil, &clierr.Error{Exit: clierr.ExitUsage, Code: "automation_key_unreadable", Message: msg.T("key_unreadable", a.KeyPath), Err: err}
	}
	key, err := ParsePEM(data)
	if err != nil {
		return nil, &clierr.Error{Exit: clierr.ExitUsage, Code: "automation_key_invalid", Message: msg.T("key_invalid", a.KeyPath), Hint: msg.T("key_invalid_fix"), Err: err}
	}
	return key, nil
}

// Generate makes a new key and its PKCS#8 PEM encoding.
func Generate() (ed25519.PrivateKey, []byte, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePEM reads a PKCS#8 PEM ("PRIVATE KEY") Ed25519 private key.
func ParsePEM(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("no PRIVATE KEY PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("the key is %T, not Ed25519", parsed)
	}
	return key, nil
}

// PublicKey is the public key as the Portal takes it: base64url without padding of the raw 32 bytes.
func PublicKey(pub ed25519.PublicKey) string { return base64.RawURLEncoding.EncodeToString(pub) }

// KeyID is "sha256:" and the lowercase hex SHA-256 of the raw 32 public-key bytes.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}
