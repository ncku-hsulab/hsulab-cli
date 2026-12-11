//go:build windows

package agentunit

import (
	"os"
	"syscall"
)

// DetachConsole hides the console window a scheduled task opens for the agent.
func DetachConsole() {
	if _, ok := os.LookupEnv("HSULAB_AGENT_KEEP_CONSOLE"); ok {
		return
	}
	_, _, _ = syscall.NewLazyDLL("kernel32.dll").NewProc("FreeConsole").Call()
}
