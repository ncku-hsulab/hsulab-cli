//go:build windows

package machinecmd

import "context"

// Windows has no sudo: `machine add` runs in an elevated PowerShell as the person themselves.
func reexecAsOwner(context.Context) (bool, error) { return false, nil }

// rootHelper is never available on Windows.
type rootHelper struct{}

type helperReply struct {
	Stdout, Stderr []byte
	Exit           int
}

func rootHelperFromEnv() *rootHelper { return nil }

func (*rootHelper) run([]string, []byte) (helperReply, error) { panic("no root helper on Windows") }
