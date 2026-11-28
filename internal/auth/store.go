// Package auth signs the CLI in to the Portal with OAuth 2.0 and keeps its tokens fresh.
//
// The Portal issues one rotating refresh token per CLI sign-in and short-lived access tokens
// per resource (the Portal API and the website API). Rotation means two processes must never
// spend the same refresh token, so every refresh happens under a file lock and re-reads the
// store first.
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/ncku-hsulab/hsulab-cli/internal/config"
)

const keyringService = "hsulab-cli"

// AccessToken is a cached bearer token for one resource.
type AccessToken struct {
	Token  string    `json:"token"`
	Expiry time.Time `json:"expiry"`
}

// Valid reports whether the token is usable for at least the given margin.
func (t AccessToken) Valid(now time.Time, margin time.Duration) bool {
	return t.Token != "" && now.Add(margin).Before(t.Expiry)
}

// Identity is who the credentials belong to, from the ID token at sign-in.
type Identity struct {
	Subject  string `json:"sub"`
	Username string `json:"username,omitempty"`
	Name     string `json:"name,omitempty"`
	Email    string `json:"email,omitempty"`
}

// Credentials are everything stored for one Portal.
type Credentials struct {
	Portal       string                 `json:"portal"`
	Server       ServerConfig           `json:"server"`
	RefreshToken string                 `json:"refreshToken"`
	Access       map[string]AccessToken `json:"access,omitempty"`
	Identity     Identity               `json:"identity"`
	DeviceName   string                 `json:"deviceName,omitempty"`
	SignedInAt   time.Time              `json:"signedInAt"`
}

// Store persists credentials in the OS keychain, falling back to an owner-only file when no
// keychain is available (typical on headless Linux servers).
type Store interface {
	Load(portal string) (*Credentials, error)
	Save(creds *Credentials) error
	Delete(portal string) error
	// Location describes where credentials are kept, for `auth status`.
	Location() string
}

// ErrNoCredentials means nothing is stored for the Portal.
var ErrNoCredentials = errors.New("no stored credentials")

// NewStore picks the keychain when it works, otherwise the file store.
// $HSULAB_CREDENTIAL_STORE=file forces the file store.
func NewStore() (Store, error) {
	dir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	file := &fileStore{path: filepath.Join(dir, "credentials.json")}
	switch {
	case os.Getenv("HSULAB_CREDENTIAL_STORE") == "file":
		file.reason = "HSULAB_CREDENTIAL_STORE=file"
		return file, nil
	case !keyringAvailable():
		file.reason = "no system keychain available"
		return file, nil
	}
	return &keyringStore{fallback: file}, nil
}

func keyringAvailable() bool {
	// A read of a missing item distinguishes "keychain works" from "no keychain service".
	_, err := keyring.Get(keyringService, "probe")
	return err == nil || errors.Is(err, keyring.ErrNotFound)
}

type keyringStore struct{ fallback *fileStore }

func (s *keyringStore) Location() string { return "system keychain" }

func (s *keyringStore) Load(portal string) (*Credentials, error) {
	secret, err := keyring.Get(keyringService, portal)
	if errors.Is(err, keyring.ErrNotFound) {
		// Credentials written while the keychain was unavailable.
		return s.fallback.Load(portal)
	}
	if err != nil {
		return nil, fmt.Errorf("read keychain: %w", err)
	}
	creds := &Credentials{}
	if err := json.Unmarshal([]byte(secret), creds); err != nil {
		return nil, fmt.Errorf("decode stored credentials: %w", err)
	}
	return creds, nil
}

func (s *keyringStore) Save(creds *Credentials) error {
	data, err := json.Marshal(creds) //nolint:gosec // credentials are serialized only into the keychain
	if err != nil {
		return err
	}
	if err := keyring.Set(keyringService, creds.Portal, string(data)); err != nil {
		return fmt.Errorf("write keychain: %w", err)
	}
	// Never leave an older plaintext copy behind once the keychain holds the credentials.
	return s.fallback.Delete(creds.Portal)
}

func (s *keyringStore) Delete(portal string) error {
	err := keyring.Delete(keyringService, portal)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("delete keychain item: %w", err)
	}
	return s.fallback.Delete(portal)
}

// fileStore keeps credentials for every Portal in one 0600 JSON file.
type fileStore struct {
	path   string
	reason string // why the keychain is not used, for Location
}

func (s *fileStore) Location() string {
	if s.reason == "" {
		return s.path
	}
	return s.path + " (" + s.reason + ")"
}

func (s *fileStore) all() (map[string]*Credentials, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]*Credentials{}, nil
	}
	if err != nil {
		return nil, err
	}
	all := map[string]*Credentials{}
	if err := json.Unmarshal(data, &all); err != nil {
		return nil, fmt.Errorf("decode %s: %w", s.path, err)
	}
	return all, nil
}

func (s *fileStore) Load(portal string) (*Credentials, error) {
	all, err := s.all()
	if err != nil {
		return nil, err
	}
	creds, ok := all[portal]
	if !ok {
		return nil, ErrNoCredentials
	}
	return creds, nil
}

func (s *fileStore) Save(creds *Credentials) error {
	all, err := s.all()
	if err != nil {
		return err
	}
	all[creds.Portal] = creds
	return s.write(all)
}

func (s *fileStore) Delete(portal string) error {
	all, err := s.all()
	if err != nil {
		return err
	}
	if _, ok := all[portal]; !ok {
		return nil
	}
	delete(all, portal)
	if len(all) == 0 {
		err := os.Remove(s.path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return s.write(all)
}

func (s *fileStore) write(all map[string]*Credentials) error {
	data, err := json.MarshalIndent(all, "", "  ") //nolint:gosec // written only to the 0600 credentials file
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(s.path, data, 0o600)
}
