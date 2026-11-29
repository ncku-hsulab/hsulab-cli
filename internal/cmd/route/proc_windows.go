//go:build windows

package route

import (
	"errors"
	"math"
	"os"
	"syscall"
)

// processAlive reports whether pid is a running process.
func processAlive(pid int) bool {
	if pid <= 0 || pid > math.MaxInt32 {
		return false
	}
	const stillActive = 259
	handle, err := syscall.OpenProcess(syscall.PROCESS_QUERY_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer func() { _ = syscall.CloseHandle(handle) }()
	var code uint32
	if err := syscall.GetExitCodeProcess(handle, &code); err != nil {
		return false
	}
	return code == stillActive
}

// interruptProcess is not possible across consoles on Windows; `expose stop` deletes the
// route through the Portal instead and the running command stops at its next heartbeat.
func interruptProcess(int) error { return errors.ErrUnsupported }

// detachConsole hides the console window a scheduled task opens for the agent.
func detachConsole() {
	if _, ok := os.LookupEnv("HSULAB_AGENT_KEEP_CONSOLE"); ok {
		return
	}
	_, _, _ = syscall.NewLazyDLL("kernel32.dll").NewProc("FreeConsole").Call()
}
