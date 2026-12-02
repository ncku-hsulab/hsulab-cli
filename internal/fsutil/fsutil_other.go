//go:build !windows

package fsutil

import "os"

// IsTransient is always false outside Windows: an open file never blocks a rename or removal.
func IsTransient(error) bool { return false }

func chmod(name string, mode os.FileMode) error { return os.Chmod(name, mode) }
