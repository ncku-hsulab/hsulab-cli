//go:build !windows

package agentunit

// DetachConsole is needed on Windows only.
func DetachConsole() {}
