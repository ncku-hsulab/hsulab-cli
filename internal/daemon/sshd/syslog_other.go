//go:build windows || plan9 || js || wasip1

package sshd

// systemLog drops the line: the principals helper does not run on this platform.
func systemLog(bool, string) {}
