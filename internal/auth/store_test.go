package auth

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"
)

// fakeKeyring enforces Windows Credential Manager's 2560-byte limit.
type fakeKeyring map[string]string

func (k fakeKeyring) Get(service, user string) (string, error) {
	v, ok := k[service+"/"+user]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}

func (k fakeKeyring) Set(service, user, secret string) error {
	if len(secret) > 2560 {
		return keyring.ErrSetDataTooBig
	}
	k[service+"/"+user] = secret
	return nil
}

func (k fakeKeyring) Delete(service, user string) error {
	if _, ok := k[service+"/"+user]; !ok {
		return keyring.ErrNotFound
	}
	delete(k, service+"/"+user)
	return nil
}

func TestKeyringStoreSplitsLargeCredentials(t *testing.T) {
	kr := fakeKeyring{}
	store := &keyringStore{kr: kr, fallback: &fileStore{path: filepath.Join(t.TempDir(), "credentials.json")}}
	jwt := strings.Repeat("x", 1400)
	creds := &Credentials{
		Portal: "https://portal.test", RefreshToken: strings.Repeat("r", 300), SignedInAt: time.Unix(0, 0).UTC(),
		Access: map[string]AccessToken{"portal": {Token: jwt}, "site": {Token: jwt}},
	}
	if err := store.Save(creds); err != nil {
		t.Fatalf("save %d-byte credentials: %v", 2*len(jwt), err)
	}
	if len(kr) < 3 {
		t.Fatalf("expected the credentials split over several items, got %d", len(kr))
	}
	got, err := store.Load(creds.Portal)
	if err != nil || got.Access["site"].Token != jwt || got.RefreshToken != creds.RefreshToken {
		t.Fatalf("load: %v", err)
	}

	// Smaller credentials replace the parts; no stale part stays behind.
	creds.Access = nil
	if err := store.Save(creds); err != nil {
		t.Fatal(err)
	}
	if len(kr) != 1 {
		t.Fatalf("stale parts left: %v", len(kr))
	}
	if got, err := store.Load(creds.Portal); err != nil || got.RefreshToken != creds.RefreshToken {
		t.Fatalf("load small: %v", err)
	}

	creds.Access = map[string]AccessToken{"portal": {Token: jwt}, "site": {Token: jwt}}
	if err := store.Save(creds); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(creds.Portal); err != nil {
		t.Fatal(err)
	}
	if len(kr) != 0 {
		t.Fatalf("items left after delete: %d", len(kr))
	}
}
