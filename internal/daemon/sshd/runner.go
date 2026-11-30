// Package sshd is the target side of HsuLab SSH (design section 4.6): it gates SSH tunnels to the
// local sshd, reports the host keys signed by the machine key, and in Portal-certificate mode
// installs the sshd drop-in, the principals helper and the CA key. Shared-server mode creates local
// accounts for the people the owner allows. Every system call goes through Runner, so tests run
// against a temporary root and fakes.
package sshd

import (
	"context"
	"os/exec"
)

// Runner runs system tools. Production uses ExecRunner; tests record calls.
type Runner interface {
	// Run runs a tool and returns an error when it fails.
	Run(ctx context.Context, name string, args ...string) error
	// Output runs a tool and returns its standard output.
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs the tools on this machine. The tools are fixed names and arguments built here.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // fixed system tools
	if err != nil {
		return &CommandError{Name: name, Err: err, Output: string(out)}
	}
	return nil
}

// Output implements Runner.
func (ExecRunner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).Output() //nolint:gosec // fixed system tools
	if err != nil {
		return out, &CommandError{Name: name, Err: err}
	}
	return out, nil
}

// CommandError is a failed system tool. Output is the tool's text, kept for the operator and never
// sent to peers.
type CommandError struct {
	Name   string
	Err    error
	Output string
}

func (e *CommandError) Error() string { return e.Name + ": " + e.Err.Error() }

// Unwrap returns the exec error.
func (e *CommandError) Unwrap() error { return e.Err }
