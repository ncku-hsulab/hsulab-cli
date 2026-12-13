//go:build connect2

// Package mesh connects wireguard-go to authenticated Connect streams without
// opening a UDP socket. The caller supplies the TUN and the verified peer set.
package mesh

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// Each peer owns one bidirectional relay stream. Endpoints are local routing
// labels only. WireGuard authenticates the peer and enforces its exact host route.
type link struct {
	traffic  linkTraffic
	stream   Stream
	direct   Direct
	endpoint netip.AddrPort
	fixed    bool
	send     sync.Mutex
	once     sync.Once
	done     chan struct{}
}

func (l *link) close() {
	l.once.Do(func() {
		if l.direct.Selector != nil {
			l.direct.Selector.Revoke()
			_ = l.direct.Conn.Close()
		}
		_ = l.stream.SetDeadline(time.Now())
		_ = l.stream.Close()
		close(l.done)
	})
}

func (l *link) receive(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
	data, err := protocol.ReadDatagram(l.stream, packets[0])
	if err != nil {
		l.close()
		return 0, net.ErrClosed
	}
	l.traffic.rx.Add(uint64(len(data)))
	sizes[0] = len(data)
	endpoints[0] = &conn.StdNetEndpoint{AddrPort: l.endpoint}
	return 1, nil
}

type relayBind struct {
	mu             sync.RWMutex
	opened, closed bool
	links          map[netip.AddrPort]*link
	incoming       chan *incomingPacket
	done           chan struct{}
	readers        sync.WaitGroup
}

func (b *relayBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, 0, net.ErrClosed
	}
	if b.opened {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	b.opened = true
	fns := []conn.ReceiveFunc{b.receive}
	for _, l := range b.links {
		l.fixed = true
		fns = append(fns, l.receive)
		if l.direct.Selector != nil {
			fns = append(fns, l.receiveDirect)
		}
	}
	return fns, port, nil
}

func (b *relayBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	// wireguard-go calls Close before the initial Open.
	if b.opened && !b.closed {
		b.closed = true
		close(b.done)
		for _, l := range b.links {
			l.close()
		}
		b.readers.Wait()
	}
	return nil
}

func (b *relayBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	ep, err := netip.ParseAddrPort(s)
	if err != nil || b.links[ep] == nil {
		return nil, errors.New("unknown mesh endpoint")
	}
	return &conn.StdNetEndpoint{AddrPort: ep}, nil
}
func (*relayBind) BatchSize() int       { return 1 }
func (*relayBind) SetMark(uint32) error { return nil }

func (b *relayBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	dst, ok := ep.(*conn.StdNetEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.RLock()
	l := b.links[dst.AddrPort]
	b.mu.RUnlock()
	if l == nil {
		return net.ErrClosed
	}
	l.send.Lock()
	defer l.send.Unlock()
	for _, buf := range bufs {
		path := PathRelay
		var err error
		if l.direct.Selector != nil {
			path, err = l.direct.Selector.Send(buf, l.direct.write, l.writeRelay)
		} else {
			err = l.writeRelay(buf)
		}
		if err != nil {
			return err
		}
		l.traffic.sent(path, uint64(len(buf)))
	}
	return nil
}

func (l *link) writeRelay(buf []byte) error {
	err := protocol.WriteDatagram(l.stream, buf)
	if err != nil {
		l.close()
	}
	return err
}

// The Bind interface registers a fixed number of receive functions at Open.
// Existing links use WireGuard buffers directly. Later connections feed one
// persistent receiver, so losing one stream never stops its neighbors.
type incomingPacket struct {
	data [65535]byte
	size int
	ep   conn.Endpoint
	link *link
}

var incomingBuffers = sync.Pool{New: func() any { return new(incomingPacket) }}

func (b *relayBind) add(l *link) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.links[l.endpoint] != nil {
		return false
	}
	b.links[l.endpoint] = l
	return true
}

func (b *relayBind) remove(l *link) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.links, l.endpoint)
}

func (b *relayBind) listen(l *link) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.opened || b.closed || l.fixed {
		return
	}
	b.readers.Go(func() { b.pump(l, l.receive) })
	if l.direct.Selector != nil {
		b.readers.Go(func() { b.pump(l, l.receiveDirect) })
	}
}

func (b *relayBind) pump(l *link, read conn.ReceiveFunc) {
	sizes := make([]int, 1)
	endpoints := make([]conn.Endpoint, 1)
	bufs := make([][]byte, 1)
	for {
		p := incomingBuffers.Get().(*incomingPacket)
		bufs[0] = p.data[:]
		if _, err := read(bufs, sizes, endpoints); err != nil {
			incomingBuffers.Put(p)
			return
		}
		p.size, p.ep, p.link = sizes[0], endpoints[0], l
		select {
		case b.incoming <- p:
		case <-l.done:
			p.ep, p.link = nil, nil
			incomingBuffers.Put(p)
			return
		case <-b.done:
			p.ep, p.link = nil, nil
			incomingBuffers.Put(p)
			return
		}
	}
}

func (b *relayBind) receive(bufs [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
	for {
		select {
		case <-b.done:
			return 0, net.ErrClosed
		case p := <-b.incoming:
			ok := p.size <= len(bufs[0])
			select {
			case <-p.link.done:
				ok = false
			default:
			}
			if ok {
				sizes[0] = copy(bufs[0], p.data[:p.size])
				endpoints[0] = p.ep
			}
			p.ep, p.link = nil, nil
			incomingBuffers.Put(p)
			if ok {
				return 1, nil
			}
		}
	}
}
