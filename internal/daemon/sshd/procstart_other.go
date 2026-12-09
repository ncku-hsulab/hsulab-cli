//go:build !linux && !darwin

package sshd

import "errors"

// procStart has no start time on this platform, so no table entry matches: the principals helper refuses the
// certificate logins it would have checked against a tunnel (fail closed).
func procStart(int) (int64, error) {
	return 0, errors.New("process start time is not available on this platform")
}
