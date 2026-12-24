// Package fsutil holds the file operations that behave differently on Windows: replacing a file
// that another process has open, and telling a passing lock (antivirus, the search indexer, a
// second hsulab reading the same file) from a real lack of permission.
//
// On Windows a file opened without FILE_SHARE_DELETE (os.ReadFile, most scanners) cannot be
// renamed over or removed until it is closed; the call fails with ERROR_ACCESS_DENIED or
// ERROR_SHARING_VIOLATION although the user owns the file. Such failures usually clear within
// milliseconds, so ReadFile, Rename and Remove retry them for a short while. Elsewhere they run once.
package fsutil

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// retryFor bounds how long a transient lock is waited out.
const retryFor = 3 * time.Second

// sleep is replaced in tests.
var sleep = time.Sleep

// retry runs op until it succeeds, fails with an error that is not transient, or retryFor has
// passed. transient decides which errors are worth another attempt.
func retry(op func() error, transient func(error) bool) error {
	delay := 10 * time.Millisecond
	var waited time.Duration
	for {
		err := op()
		if err == nil || !transient(err) || waited >= retryFor {
			return err
		}
		sleep(delay)
		waited += delay
		delay = min(delay*2, 500*time.Millisecond)
	}
}

// ReadFile waits out transient Windows locks when a concurrent writer replaces
// the file. Retry the read alone, never the operation that produced its contents.
func ReadFile(path string) ([]byte, error) { return readFile(path, os.ReadFile) }

func readFile(path string, read func(string) ([]byte, error)) ([]byte, error) {
	var data []byte
	err := retry(func() error {
		var err error
		data, err = read(path)
		return err
	}, IsTransient)
	return data, err
}

// Rename renames oldpath to newpath, replacing newpath, and waits out transient Windows locks.
func Rename(oldpath, newpath string) error {
	return retry(func() error { return os.Rename(oldpath, newpath) }, IsTransient)
}

// Remove removes path; a missing file is not an error. Transient Windows locks are waited out.
func Remove(path string) error {
	err := retry(func() error { return os.Remove(path) }, IsTransient)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// WriteFileAtomic writes data to path through a temporary file in the same directory and a
// rename, so readers see the old or the new content, never a part. mode applies on Unix; on
// Windows files inherit the directory's ACL (the user's profile is private to the user) and
// only the read-only bit exists, so mode is not applied there.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	return writeFileAtomic(path, data, mode, false)
}

// WriteFileDurable is WriteFileAtomic that also reaches the disk before it returns, so a power loss leaves the old
// or the new content and never an empty file. It is for state a process cannot start without and seldom writes.
func WriteFileDurable(path string, data []byte, mode os.FileMode) error {
	return writeFileAtomic(path, data, mode, true)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode, durable bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if durable {
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := chmod(name, mode); err != nil {
		return err
	}
	if err := Rename(name, path); err != nil {
		return err
	}
	if durable {
		// The new name is durable once its directory is. Windows cannot open one to sync it.
		if dir, err := os.Open(filepath.Dir(path)); err == nil {
			_ = dir.Sync()
			_ = dir.Close()
		}
	}
	return nil
}

// IsPermission reports whether err is a lack of permission that waiting does not cure.
func IsPermission(err error) bool {
	return errors.Is(err, fs.ErrPermission)
}
