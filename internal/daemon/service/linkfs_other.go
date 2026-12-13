//go:build !unix

package service

// ErrForeign means the name already holds something hsulab did not put there. Windows has no managed link yet.
var ErrForeign = errorString("name is taken by something hsulab did not install")

type errorString string

func (e errorString) Error() string { return string(e) }

// EnsureCommandLink is a no-op where the managed binary is not linked onto PATH (Windows).
func EnsureCommandLink(Layout) (bool, error) { return false, nil }

// LinkUserCopy is a no-op on Windows: the per-user copy is left as install.ps1 wrote it.
func LinkUserCopy(string, string, int) (bool, error) { return false, nil }

// RemoveUserLink is a no-op where there is no per-user link.
func RemoveUserLink(string, string, int) error { return nil }

func removeCommandLink(Layout) error { return nil }
