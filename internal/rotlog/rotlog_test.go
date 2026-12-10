package rotlog

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The directory holds at most Keep+1 files, and their total stays under (Keep+1) × MaxBytes plus one record, however
// many records a loop writes.
func TestHotLoopStaysWithinTheCap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hsulabd.log")
	w, err := Open(path, Options{MaxBytes: 4096, Keep: 2})
	if err != nil {
		t.Fatal(err)
	}
	line := []byte(strings.Repeat("x", 99) + "\n")
	for range 100000 {
		if _, err := w.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	var total int64
	for _, e := range entries {
		info, _ := e.Info()
		total += info.Size()
	}
	if len(entries) != 3 {
		t.Fatalf("files = %d, want 3 (active + 2 backups)", len(entries))
	}
	if limit := int64(3*4096 + 100); total > limit {
		t.Fatalf("total %d bytes > limit %d", total, limit)
	}
}

func TestRotationKeepsNewestContentAndDropsTheOldest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	w, err := Open(path, Options{MaxBytes: 10, Keep: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	for _, s := range []string{"aaaaaaaa\n", "bbbbbbbb\n", "cccccccc\n"} {
		if _, err := w.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := os.ReadFile(path)
	old, _ := os.ReadFile(path + ".1")
	if string(got) != "cccccccc\n" || string(old) != "bbbbbbbb\n" {
		t.Fatalf("active %q, backup %q", got, old)
	}
	if _, err := os.Stat(path + ".2"); !os.IsNotExist(err) {
		t.Fatalf("backup beyond Keep was kept: %v", err)
	}
}

// A log from before the cap existed (the 74 GB file) is rotated when the new process opens it.
func TestOversizedLegacyFileRotatesAtOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.log")
	if err := os.WriteFile(path, bytes.Repeat([]byte("y"), 5000), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := Open(path, Options{MaxBytes: 1000, Keep: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	if info, _ := os.Stat(path); info.Size() != 0 {
		t.Fatalf("active file has %d bytes after open, want a fresh file", info.Size())
	}
	if info, _ := os.Stat(path + ".1"); info == nil || info.Size() != 5000 {
		t.Fatalf("legacy content not moved to .1")
	}
	// Open must hold exactly one handle: after Close the file can be removed (Windows refuses while one is open).
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("active file still held after Close: %v", err)
	}
}

func TestSymlinkIsRefused(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "log")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link, Options{}); err == nil {
		t.Fatal("a log at a symbolic link was opened")
	}
}

func TestDefaultsAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	w, err := Open(path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	if w.opts.MaxBytes != DefaultMaxBytes || w.opts.Keep != DefaultKeep {
		t.Fatalf("defaults = %+v", w.opts)
	}
	// Windows has no Unix permission bits (access is by ACL), so the mode is checked elsewhere only.
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 && os.Getuid() != 0 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
}
