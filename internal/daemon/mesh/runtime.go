//go:build connect2

package mesh

import (
	"context"
	"crypto/ecdh"
	"errors"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

// Runtime owns one point-to-point device. The caller resolves both enrollments
// and current reductions independently of the relay. Never accept a second
// stream while a previous incarnation is still releasing its interface.
type Runtime struct {
	Handshake Handshake
	// CrossOwner requires a destination-signed invite before LAN discovery.
	CrossOwner bool
	Keys       *keys.MeshKeys
	Target     func() authz.Target
	StateDir   string
	shared     *Activity
	Open       func(context.Context, protocol.Binding, PeerStream, *ecdh.PrivateKey, *Activity) (Pair, error)
	// Allowed reports whether the specific pair and grant are still authorized.
	// Directory and policy events call Recheck, including while a handshake runs.
	Allowed func() bool
	mu      sync.Mutex
	cancel  context.CancelFunc
}

type Pair interface {
	Done() <-chan struct{}
	Close() error
}

func (r *Runtime) Handles(kind controlv1.StreamHeader_Kind) bool {
	return kind == controlv1.StreamHeader_KIND_MESH
}

func (r *Runtime) ActiveStreams() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancel != nil {
		return 1
	}
	return 0
}

func (r *Runtime) valid() bool { return r.Allowed != nil && r.Allowed() && !r.Handshake.Peer.Revoked }

func (r *Runtime) Recheck() {
	if r.valid() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancel != nil {
		r.cancel()
	}
}

// Dial opens a dedicated stream on an existing authenticated daemon session.
// Both Dial and ServeMesh block until the device has finished shutting down.
func (r *Runtime) Dial(ctx context.Context, s transport.Session, ready func()) error {
	if !r.valid() {
		return errHandshake
	}
	st, err := s.OpenStream(ctx)
	if err != nil {
		return err
	}
	return r.run(ctx, st, nil, ready)
}

func (r *Runtime) ServeMesh(ctx context.Context, st transport.Stream, h *controlv1.StreamHeader, ready func()) error {
	if !r.Handles(h.GetKind()) {
		_ = st.Close()
		return errHandshake
	}
	return r.run(ctx, st, h, ready)
}

func (r *Runtime) run(ctx context.Context, st transport.Stream, h *controlv1.StreamHeader, ready func()) (err error) {
	defer st.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r.mu.Lock()
	if r.cancel != nil {
		r.mu.Unlock()
		return errors.New("mesh interface busy")
	}
	r.cancel = cancel
	r.mu.Unlock()
	defer func() { r.mu.Lock(); r.cancel = nil; r.mu.Unlock() }()
	if r.Open == nil || r.Keys == nil || !r.valid() {
		return errHandshake
	}
	hs := r.Handshake
	private, signed, err := r.Keys.Binding(hs.Local.Machine, hs.Local.Pin.ID, hs.Local.IP, time.Now())
	if err != nil {
		return err
	}
	hs.Signed = signed
	var local protocol.Binding
	var remote PeerStream
	if h == nil {
		local, remote, err = hs.Initiate(ctx, st)
	} else {
		local, remote, err = hs.Accept(ctx, st, h)
	}
	if err != nil {
		return err
	}
	if ctx.Err() != nil || !r.valid() || !local.Matches(local.Address(), [32]byte(private.PublicKey().Bytes()), time.Now()) {
		return errHandshake
	}
	if r.CrossOwner {
		if err := r.exchangeInvite(ctx, local, remote, h == nil); err != nil {
			return err
		}
	}
	a := r.shared
	if a == nil {
		a, err = OpenActivity(r.StateDir, local.Node(), r.Target)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, a.Close()) }()
	}
	deadline := local.Expires()
	if peerEnd := remote.Peer.Binding.Expires(); peerEnd.Before(deadline) {
		deadline = peerEnd
	}
	life, stop := context.WithDeadline(ctx, deadline)
	defer stop()
	pair, err := r.Open(life, local, remote, private, a)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, pair.Close()) }()
	if !r.valid() || life.Err() != nil {
		return errHandshake
	}
	if ready != nil {
		ready()
	}
	if r.shared != nil {
		select {
		case <-pair.Done():
			return nil
		case <-life.Done():
			return life.Err()
		}
	}
	flush := time.NewTicker(time.Minute)
	defer flush.Stop()
	for {
		select {
		case <-pair.Done():
			return nil
		case <-life.Done():
			return life.Err()
		case <-flush.C:
			if err := a.Checkpoint(); err != nil {
				return err
			}
		}
	}
}

// OpenDevice adapts a caller-supplied TUN (including an isolated test device).
func OpenDevice(nic tun.Device, local protocol.Binding, remote PeerStream, sk *ecdh.PrivateKey, a *Activity) (Pair, error) {
	node, err := start(nic, sk, local, []PeerStream{remote}, a.Target, a)
	if err != nil {
		_ = nic.Close()
		return nil, err
	}
	return &devicePair{node, node.peers[remote.Peer.Binding.Address()].link.done}, nil
}

type devicePair struct {
	node *Node
	done <-chan struct{}
}

func (p *devicePair) Done() <-chan struct{} { return p.done }
func (p *devicePair) Close() error          { p.node.Close(); return nil }
