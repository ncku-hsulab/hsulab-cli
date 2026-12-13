//go:build connect2

package mesh

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

// ListenOverlaySSH enables delivery only to a private TCP endpoint. The caller
// must authenticate each accepted connection with SSHGate before serving it.
func (u *Userspace) ListenOverlaySSH() (net.Listener, error) {
	g := u.node.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	select {
	case <-u.Done():
		return nil, net.ErrClosed
	default:
	}
	if g.ssh != nil {
		return nil, errors.New("overlay SSH already listening")
	}
	stack, sink := u.stack, g.Device
	if m, ok := g.Device.(*sshMux); ok {
		stack, sink = m.stack, m.private
	} else if _, ok := g.Device.(*singleCloseTUN); !ok || stack == nil {
		return nil, errors.New("missing private SSH stack")
	}
	l, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(u.local, 22))
	if err != nil {
		return nil, err
	}
	g.ssh = &overlayListener{Listener: l, gate: g, sink: sink}
	return g.ssh, nil
}

type overlayListener struct {
	net.Listener
	gate *filteredTUN
	sink tun.Device
}

func (l *overlayListener) Close() error {
	l.gate.mu.Lock()
	if l.gate.ssh != l {
		l.gate.mu.Unlock()
		return nil
	}
	l.gate.ssh = nil
	l.gate.mu.Unlock()
	return l.Listener.Close()
}

// sshMux keeps the host TUN (including routes, MTU and events) and the
// in-process SSH endpoint separate. Only outgoing packets share a WG reader.
type sshMux struct {
	tun.Device
	private     tun.Device
	stack       *netstack.Net
	ready       chan *sshBatch
	done        chan struct{}
	start, stop sync.Once
	err         error
}

func wrapSSHDevice(nic tun.Device, local netip.Addr) (tun.Device, error) {
	if nic == nil || !local.IsValid() {
		return nil, errors.New("invalid SSH interface")
	}
	private, stack, err := netstack.CreateNetTUN([]netip.Addr{local}, nil, 1280)
	if err != nil {
		return nil, err
	}
	return &sshMux{Device: nic, private: private, stack: stack, ready: make(chan *sshBatch), done: make(chan struct{})}, nil
}

func (m *sshMux) AddPeer(b protocol.Binding) error {
	if d, ok := m.Device.(peerRouter); ok {
		return d.AddPeer(b)
	}
	return nil
}

func (m *sshMux) RemovePeer(b protocol.Binding) error {
	if d, ok := m.Device.(peerRouter); ok {
		return d.RemovePeer(b)
	}
	return nil
}

func (m *sshMux) Close() error {
	m.stop.Do(func() {
		close(m.done)
		m.err = errors.Join(m.Device.Close(), m.private.Close())
	})
	return m.err
}

// Each reader owns a reusable batch until the WG reader finishes copying.
// Host TUNs can block indefinitely, so they cannot borrow WG's buffers while
// the private stack is responding, or vice versa.
type sshBatch struct {
	bufs    [][]byte
	sizes   []int
	n       int
	err     error
	copied  chan struct{}
	private bool
}

func (m *sshMux) pump(d tun.Device, capacity, offset int, private bool) {
	b := &sshBatch{bufs: make([][]byte, d.BatchSize()), sizes: make([]int, d.BatchSize()), copied: make(chan struct{}), private: private}
	for i := range b.bufs {
		b.bufs[i] = make([]byte, capacity)
	}
	for {
		b.n, b.err = d.Read(b.bufs, b.sizes, offset)
		select {
		case m.ready <- b:
			<-b.copied
		case <-m.done:
			// Drain pending gVisor notifications while its NIC shuts down.
			if !private || b.err != nil {
				return
			}
		}
		if b.err != nil && !errors.Is(b.err, tun.ErrTooManySegments) {
			return
		}
	}
}

func (m *sshMux) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	m.start.Do(func() {
		go m.pump(m.Device, len(bufs[0]), offset, false)
		go m.pump(m.private, len(bufs[0]), offset, true)
	})
	select {
	case <-m.done:
		return 0, os.ErrClosed
	case b := <-m.ready:
		n, err := b.n, b.err
		for i, size := range b.sizes[:n] {
			raw := b.bufs[i][offset : offset+size]
			sizes[i] = 0
			if sshSource(raw) == b.private {
				sizes[i] = copy(bufs[i][offset:], raw)
			}
		}
		b.copied <- struct{}{}
		return n, err
	}
}

// filteredTUN.Read fully validates IP and transport headers before routing.
// Here we only separate TCP source port 22 from all other outbound traffic.
func sshSource(raw []byte) bool {
	if len(raw) >= 40 && raw[0]>>4 == 4 && raw[9] == 6 {
		return raw[20] == 0 && raw[21] == 22
	}
	return len(raw) >= 60 && raw[0]>>4 == 6 && raw[6] == 6 && raw[40] == 0 && raw[41] == 22
}
