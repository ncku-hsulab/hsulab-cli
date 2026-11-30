//go:build linux

package forward

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// wildcardListening reports whether a local TCP listener is bound to the wildcard address (0.0.0.0 or
// [::]) on port. It reads the kernel's socket tables, so it needs no privilege and sends nothing.
// An unreadable table answers false: the mount then reports listen_failed, the honest fallback.
func wildcardListening(port int) bool {
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if tableHasWildcard(table, port) {
			return true
		}
	}
	return false
}

func tableHasWildcard(path string, port int) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	want := fmt.Sprintf("%04X", port)
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first { // header line
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		// fields: sl, local_address, rem_address, st (0A = LISTEN), ...
		if len(fields) < 4 || fields[3] != "0A" {
			continue
		}
		local := strings.Split(fields[1], ":")
		if len(local) != 2 || local[1] != want {
			continue
		}
		if strings.Trim(local[0], "0") == "" {
			return true
		}
	}
	return false
}
