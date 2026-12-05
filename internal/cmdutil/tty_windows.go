//go:build windows

package cmdutil

import (
	"context"
	"io"
)

// On Windows a prompt reads through the input queue: the CLI never starts an elevated child in the same
// console (it says to open an administrator PowerShell instead), so no other process competes for the input.
func terminalFD(io.Reader) (int, bool) { return 0, false }

func readTerminalLine(context.Context, int, func()) (string, error) { panic("not a terminal") }

// FlushTerminalInput does nothing on Windows.
func FlushTerminalInput(io.Reader) {}
