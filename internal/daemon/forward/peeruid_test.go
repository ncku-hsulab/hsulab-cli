package forward

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// The socket tables print each 32-bit word of an address in the kernel's byte order; the uid is the eighth column.
func TestSocketTableUID(t *testing.T) {
	table := []byte(`  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 02004D7F:22B8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0
   1: 02004D7F:22B8 0100007F:A1B2 01 00000000:00000000 00:00000000 00000000     0        0 101 1 0
   2: 0100007F:A1B2 02004D7F:22B8 01 00000000:00000000 00:00000000 00000000  1001        0 102 1 0
`)
	client := netip.MustParseAddrPort("127.0.0.1:41394")
	server := netip.MustParseAddrPort("127.77.0.2:8888")
	if uid, ok := socketTableUID(table, client, server, binary.LittleEndian); !ok || uid != 1001 {
		t.Fatalf("uid = %d %v, want the client's 1001", uid, ok)
	}
	if _, ok := socketTableUID(table, netip.MustParseAddrPort("127.0.0.1:1"), server, binary.LittleEndian); ok {
		t.Fatal("a socket that is not in the table was found")
	}
	v6 := []byte("header\n   0: 00000000000000000000000001000000:A1B2 00000000000000000000000001000000:22B8 01 0:0 0:0 0 1002 0 1\n")
	loop := netip.MustParseAddr("::1")
	if uid, ok := socketTableUID(v6, netip.AddrPortFrom(loop, 0xA1B2), netip.AddrPortFrom(loop, 8888), binary.LittleEndian); !ok || uid != 1002 {
		t.Fatalf("tcp6 uid = %d %v", uid, ok)
	}
}
