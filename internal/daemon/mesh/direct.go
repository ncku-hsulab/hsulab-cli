//go:build connect2

package mesh

import (
	"io"
	"net"
	"net/netip"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// DatagramConn is a dedicated, unconnected UDP socket or its datagram adapter.
// Close must interrupt reads and writes. Discovery runs outside this bind.
type DatagramConn interface {
	ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort([]byte, netip.AddrPort) (int, error)
	Close() error
}

// Direct belongs to one peer. Keep the selector to refresh signed probes.
type Direct struct {
	Selector *PathSelector
	Conn     DatagramConn
}

func (d Direct) valid(local, peer protocol.Binding) bool {
	s := d.Selector
	if d.Conn == nil || s == nil || s.local != local || s.peer != peer {
		return false
	}
	_, ok := s.Current(time.Now())
	return ok
}

func (d Direct) write(ep netip.AddrPort, packet []byte) error {
	n, err := d.Conn.WriteToUDPAddrPort(packet, ep)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

func (l *link) receiveDirect(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
	for {
		n, src, err := l.direct.Conn.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			// This reader exits permanently. Keep the independent relay alive.
			l.direct.Selector.disableDirect()
			return 0, net.ErrClosed
		}
		if n <= 0 || n > len(packets[0]) || !l.direct.Selector.accepts(src, time.Now()) {
			continue
		}
		l.traffic.rx.Add(uint64(n))
		sizes[0] = n
		endpoints[0] = &conn.StdNetEndpoint{AddrPort: l.endpoint}
		return 1, nil
	}
}
