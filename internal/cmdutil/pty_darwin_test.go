//go:build darwin

package cmdutil

import (
	"bytes"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ptySlaveName grants and unlocks the master and returns the slave's path (posix_openpt on macOS).
func ptySlaveName(master int) (string, error) {
	if err := unix.IoctlSetInt(master, unix.TIOCPTYGRANT, 0); err != nil {
		return "", err
	}
	if err := unix.IoctlSetInt(master, unix.TIOCPTYUNLK, 0); err != nil {
		return "", err
	}
	buf := make([]byte, 128)
	//nolint:staticcheck // x/sys has no wrapper for TIOCPTYGNAME (ptsname); test helper only
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(master), uintptr(unix.TIOCPTYGNAME), uintptr(unsafe.Pointer(&buf[0]))); errno != 0 {
		return "", errno
	}
	return string(buf[:bytes.IndexByte(buf, 0)]), nil
}
