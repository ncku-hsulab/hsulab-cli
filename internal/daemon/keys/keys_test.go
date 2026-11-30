package keys

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFileBackendCreatesOnceWith0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "machine.key")
	// The daemon checks POSIX mode bits on Unix only (cmd/daemoncmd/run.go). Windows reports
	// 0666 for every writable file whatever the ACL, so the mode check is off there and the key is
	// restricted by the icacls ACL that daemoncmd applies instead.
	b := &FileBackend{Path: path, CheckMode: runtime.GOOS != "windows"}
	id, created, err := Ensure(b)
	if err != nil || !created {
		t.Fatalf("first Ensure: created=%v err=%v", created, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode %o, want 0600", info.Mode().Perm())
		}
	}
	again, created, err := Ensure(b)
	if err != nil || created {
		t.Fatalf("second Ensure: created=%v err=%v", created, err)
	}
	if again.KeyID() != id.KeyID() {
		t.Fatal("reloaded key differs from the created key")
	}
	if _, err := b.Create(); !errors.Is(err, ErrExists) {
		t.Fatalf("Create over an existing key: %v, want ErrExists", err)
	}
}

func TestFileBackendRejectsWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes only")
	}
	path := filepath.Join(t.TempDir(), "machine.key")
	b := &FileBackend{Path: path, CheckMode: true}
	if _, err := b.Create(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Load(); err == nil {
		t.Fatal("a world-readable key file was accepted")
	}
}

func TestTLSConfigUsesALPNAndClientCert(t *testing.T) {
	id, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := TLSConfig(id, timeNowForTest())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "hsulab-connect/1" {
		t.Fatalf("ALPN = %v", cfg.NextProtos)
	}
	if len(cfg.Certificates) != 1 || len(cfg.Certificates[0].Certificate) != 1 {
		t.Fatal("client certificate missing")
	}
}
