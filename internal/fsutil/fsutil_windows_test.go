//go:build windows

package fsutil

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// openWithoutDeleteShare opens path the way os.Open does on Windows: other processes may read
// and write it, but not rename over it or delete it.
func openWithoutDeleteShare(t *testing.T, path string) syscall.Handle {
	t.Helper()
	return openWithShare(t, path, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE)
}

func openWithShare(t *testing.T, path string, share uint32) syscall.Handle {
	t.Helper()
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, share, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestReadFileWaitsForSharingViolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(path, []byte("current"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := openWithShare(t, path, 0)
	// Release only once ReadFile has encountered the lock. No timing race.
	original := sleep
	released := false
	t.Cleanup(func() {
		sleep = original
		if !released {
			_ = syscall.CloseHandle(h)
		}
	})
	sleep = func(delay time.Duration) {
		if released {
			original(delay)
			return
		}
		if err := syscall.CloseHandle(h); err != nil {
			t.Fatal(err)
		}
		released = true
	}
	got, err := ReadFile(path)
	if err != nil || !released || string(got) != "current" {
		t.Fatalf("read after sharing violation: released=%t, err=%v", released, err)
	}
}

// A reader holding the target open makes a plain rename fail; WriteFileAtomic waits until the
// reader closes it.
func TestWriteFileAtomicWaitsForReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := openWithoutDeleteShare(t, path)
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = syscall.CloseHandle(h)
	}()
	if err := WriteFileAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic while a reader held the file: %v", err)
	}
	got, _ := os.ReadFile(path)
	if string(got) != "new" {
		t.Fatalf("content %q", got)
	}
}

func TestIsTransientOnSharingViolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locked")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := openWithoutDeleteShare(t, path)
	defer func() { _ = syscall.CloseHandle(h) }()
	err := os.Remove(path)
	if err == nil || !IsTransient(err) {
		t.Fatalf("remove of an open file: %v, transient=%v", err, IsTransient(err))
	}
}
