//go:build connect2 && windows

package mesh

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
)

const windowsTunnelName = "hsulab0"

// OpenWindowsDevice implements Runtime.Open. Runtime handles cancellation,
// expiry and stream shutdown, and waits for Close before replacing a session.
func OpenWindowsDevice(ctx context.Context, local protocol.Binding, remote PeerStream, sk *ecdh.PrivateKey, a *Activity) (Pair, error) {
	if a == nil || remote.Stream == nil || remote.Peer.Revoked {
		return nil, errors.New("invalid Windows mesh session")
	}
	nic, err := CreateWindowsTUN(ctx, local, []protocol.Binding{remote.Peer.Binding})
	if err != nil {
		return nil, err
	}
	p, err := OpenDevice(nic, local, remote, sk, a)
	if err != nil {
		return nil, errors.Join(err, nic.Close())
	}
	return &windowsPair{Pair: p, nic: nic}, nil
}

type windowsPair struct {
	Pair
	nic tun.Device
}

func (p *windowsPair) Close() error {
	// WireGuard drops the underlying Close error; return it to the supervisor.
	return errors.Join(p.Pair.Close(), p.nic.Close())
}

type windowsTUN struct {
	tun.Device
	local    protocol.Binding
	luid     uint64
	mtu      atomic.Uint32
	mu       sync.Mutex
	peers    platformRoutes
	closed   bool
	closeErr error
}

// CreateWindowsTUN owns only a new Wintun adapter and on-link host routes.
// Pass no initial peers for OpenPool. Windows removes the nonpersistent
// address and remaining routes with the adapter, including on process exit.
func CreateWindowsTUN(ctx context.Context, local protocol.Binding, peers []protocol.Binding) (tun.Device, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !local.Valid(time.Now()) {
		return nil, errors.New("invalid Windows mesh binding")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range ifaces {
		if strings.EqualFold(iface.Name, windowsTunnelName) {
			return nil, errors.New("hsulab0 already exists")
		}
	}
	if err := checkWindowsRoute(local.Address()); err != nil {
		return nil, err
	}
	// A stable per-enrollment GUID avoids generating a Network Location
	// Awareness profile for each reconnect. Never open an existing adapter.
	id := uuid.NewHash(sha256.New(), uuid.NameSpaceURL, []byte("hsulab.internal/mesh/"+local.Node()), 8)
	guid, err := windows.GUIDFromString("{" + id.String() + "}")
	if err != nil {
		return nil, err
	}
	const mtu = 1280
	nic, err := tun.CreateTUNWithRequestedGUID(windowsTunnelName, &guid, mtu)
	if err != nil {
		return nil, fmt.Errorf("create Wintun adapter: %w", err)
	}
	native, ok := nic.(*tun.NativeTun)
	if !ok || native.LUID() == 0 {
		return nil, errors.Join(errors.New("missing Wintun interface ID"), nic.Close())
	}
	w := &windowsTUN{Device: nic, local: local, luid: native.LUID(), peers: make(platformRoutes)}
	w.mtu.Store(mtu)
	setup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := configureWindowsAddress(setup, w.luid, local.Address(), mtu); err != nil {
		return nil, errors.Join(err, w.Close())
	}
	for _, peer := range peers {
		if err := w.AddPeer(peer); err != nil {
			return nil, errors.Join(err, w.Close())
		}
	}
	if err := setup.Err(); err != nil {
		return nil, errors.Join(err, w.Close())
	}
	return w, nil
}

// NativeTun.ForceMTU sends an event, but its own MTU field isn't synchronized
// with the WireGuard event reader. Publish the confirmed value separately.
func (w *windowsTUN) MTU() (int, error) { return int(w.mtu.Load()), nil }

func (w *windowsTUN) setMeshMTU(mtu int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return net.ErrClosed
	}
	var size uint32
	switch mtu {
	case 1280:
		size = 1280
	case 1420:
		size = 1420
	default:
		return errors.New("invalid Windows mesh MTU")
	}
	native, ok := w.Device.(*tun.NativeTun)
	if !ok || native == nil || w.luid == 0 || native.LUID() != w.luid {
		return errors.New("missing owned Wintun adapter")
	}
	if err := setWindowsMTU(w.luid, w.local.Address(), size); err != nil {
		return err
	}
	w.mtu.Store(size)
	native.ForceMTU(mtu)
	return nil
}

func (w *windowsTUN) AddPeer(peer protocol.Binding) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return net.ErrClosed
	}
	if err := w.peers.prepare(w.local, peer, w.deleteRoute); err != nil {
		return err
	}
	addr := peer.Address()
	if err := checkWindowsRoute(addr); err != nil {
		return err
	}
	if err := windowsHostRoute(w.luid, addr, false); err != nil {
		return err
	}
	w.peers[addr] = platformRoute{binding: peer}
	return nil
}

func (w *windowsTUN) RemovePeer(peer protocol.Binding) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.peers.release(peer, w.deleteRoute)
}

func (w *windowsTUN) deleteRoute(addr netip.Addr) error {
	return windowsHostRoute(w.luid, addr, true)
}

func (w *windowsTUN) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.closed {
		w.closed = true
		w.closeErr = errors.Join(w.Device.Close(), waitWindowsDetach(w.luid, w.local.Address()))
		clear(w.peers)
	}
	return w.closeErr
}
