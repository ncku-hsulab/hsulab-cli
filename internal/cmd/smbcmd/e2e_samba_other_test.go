//go:build !darwin

package smbcmd

import "testing"

// sambaMounter is this computer's real mounter: run it only in a disposable system.
func sambaMounter(t *testing.T) mounter {
	t.Helper()
	e := newEnv(t)
	m, err := systemMounter(e.f.IOStreams)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
