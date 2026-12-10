//go:build !unix

package service

import "errors"

// spawnDetached is not used on Windows, where service definitions are not rewritten.
func spawnDetached(string, ...string) error {
	return errors.New("detached helpers are not supported here")
}
