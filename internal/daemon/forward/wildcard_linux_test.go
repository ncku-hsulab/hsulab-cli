//go:build linux

package forward

import (
	"os"
	"path/filepath"
	"testing"
)

// The table format is the kernel's: a header, then one socket per line with the local address as
// hex IP:port and the state (0A is LISTEN).
const sampleTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:22B8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1
   1: 0100007F:22B8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2
   2: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3
   3: 00000000:1F90 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 4
`

func TestTableHasWildcard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tcp")
	if err := os.WriteFile(path, []byte(sampleTCP), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		port int
		want bool
	}{
		{8888, true},  // 0.0.0.0:8888 listening
		{8080, false}, // 127.0.0.1:8080 only
		{8880, false}, // nothing on 8880
	}
	for _, c := range cases {
		if got := tableHasWildcard(path, c.port); got != c.want {
			t.Errorf("port %d: got %v want %v", c.port, got, c.want)
		}
	}
	// Port 8888 is 0x22B8. Line 3 has the same port as a non-listening socket and must not count.
	if tableHasWildcard(path, 0x1F90) {
		t.Errorf("a socket that is not in LISTEN must not count")
	}
}
