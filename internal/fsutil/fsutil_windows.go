//go:build windows

package fsutil

import (
	"errors"
	"os"
	"syscall"
)

// Windows error codes a concurrent open causes.
const (
	errorAccessDenied     syscall.Errno = 5
	errorSharingViolation syscall.Errno = 32
	errorLockViolation    syscall.Errno = 33
)

// IsTransient reports whether err may be another process holding the file open.
// ERROR_ACCESS_DENIED is included: renaming over, or deleting, a file that is open without
// FILE_SHARE_DELETE (or a running executable's image) reports it rather than a sharing violation.
func IsTransient(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	return errno == errorAccessDenied || errno == errorSharingViolation || errno == errorLockViolation
}

// chmod does nothing: Windows has no owner/group/other bits, and the read-only bit that
// os.Chmod sets would only get in the way of the next replacement.
func chmod(string, os.FileMode) error { return nil }
