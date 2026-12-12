//go:build connect2

package mesh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

const requestType = "hsulab.mesh-probe-request/1"

// NewProbedDirect attaches automatic probing to a dedicated, unconnected UDP
// socket. The caller provides a thread-safe snapshot of authenticated candidates.
// On success the bind owns the socket. The first bind read starts the scheduler.
func NewProbedDirect(conn DatagramConn, local, peer protocol.Binding, peerPin policy.PinnedKey, signer *keys.Identity, candidates func() ProbeCandidates) (*Direct, error) {
	s := NewPathSelector(local, peer, peerPin)
	if conn == nil || signer == nil || len(signer.Ed25519Private) != ed25519.PrivateKeySize || candidates == nil ||
		!(Enrollment{Machine: peer.Node(), Pin: peerPin, IP: peer.Address()}).valid() || !s.live(time.Now()) {
		return nil, errors.New("invalid direct probe configuration")
	}
	pin, err := signer.PinnedKey()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &probeSocket{
		DatagramConn: conn, selector: s, signer: signer, pin: pin, candidates: candidates,
		ctx: ctx, cancel: cancel, waiting: make(map[string]chan probeReply),
	}
	return &Direct{Selector: s, Conn: c}, nil
}

type probeSocket struct {
	DatagramConn
	selector   *PathSelector
	signer     *keys.Identity
	pin        policy.PinnedKey
	candidates func() ProbeCandidates
	ctx        context.Context
	cancel     context.CancelFunc
	start      sync.Once
	mu         sync.Mutex
	waiting    map[string]chan probeReply
	// One reader owns the recent request ring. Only a challenge we issued
	// ourselves can promote a path, even after a request leaves this ring.
	recent [64]string
	next   int
}

type probeReply struct {
	source netip.AddrPort
	env    policy.Envelope
	size   int
}

func (c *probeSocket) Close() error {
	c.cancel()
	return c.DatagramConn.Close()
}

func (c *probeSocket) send(dst netip.AddrPort, doc protocol.Probe, size int) error {
	if c.ctx.Err() != nil {
		return net.ErrClosed
	}
	payload, err := jcs.Marshal(doc)
	if err != nil {
		return err
	}
	sig, err := policy.SignEd25519(c.pin, c.signer.Ed25519Private, payload)
	if err != nil {
		return err
	}
	data, err := policy.NewEnvelope(payload, sig).Canonical()
	if err != nil {
		return err
	}
	if size != 0 {
		if len(data) > size {
			return errors.New("probe exceeds requested size")
		}
		data = append(data, bytes.Repeat([]byte{' '}, size-len(data))...)
	}
	return (Direct{Conn: c.DatagramConn}).write(dst, data)
}

func (c *probeSocket) exchange(ctx context.Context, req protocol.Probe, size int) (netip.AddrPort, policy.Envelope, int, error) {
	wait := make(chan probeReply, 1)
	c.mu.Lock()
	c.waiting[req.Nonce] = wait
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.waiting, req.Nonce)
		c.mu.Unlock()
	}()
	req.Type = requestType
	req.From, req.To = req.To, req.From
	if err := c.send(req.Endpoint, req, size); err != nil {
		return netip.AddrPort{}, policy.Envelope{}, 0, err
	}
	select {
	case <-ctx.Done():
		return netip.AddrPort{}, policy.Envelope{}, 0, ctx.Err()
	case reply := <-wait:
		return reply.source, reply.env, reply.size, nil
	}
}

// WireGuard datagrams begin with a little-endian message type 1..4. A JSON
// envelope is always control traffic and must never enter WireGuard's reader.
func (c *probeSocket) ReadFromUDPAddrPort(buf []byte) (int, netip.AddrPort, error) {
	c.start.Do(func() { go c.selector.RunProbes(c.ctx, c.candidates, c.exchange) })
	for {
		n, src, err := c.DatagramConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			c.cancel()
			return 0, netip.AddrPort{}, err
		}
		if n <= 0 || n > len(buf) {
			continue
		}
		if buf[0] != '{' {
			return n, src, nil
		}
		c.handle(src, buf[:n])
	}
}

func (c *probeSocket) handle(src netip.AddrPort, data []byte) {
	if len(data) > 1472 || !src.Addr().IsGlobalUnicast() || src.Port() == 0 || c.ctx.Err() != nil {
		return
	}
	allowed := c.candidates()
	if src != allowed.LAN && src != allowed.Punch {
		return
	}
	s := c.selector
	if _, ok := s.Current(time.Now()); !ok {
		return
	}
	env, err := policy.DecodeEnvelope(bytes.TrimRight(data, " "))
	if err != nil {
		return
	}
	doc, _, err := identity.Open[protocol.Probe](env, identity.Authority{Keys: []policy.PinnedKey{s.pin}})
	if err != nil || doc.From != s.peer.Node() || doc.To != s.local.Node() {
		return
	}
	switch doc.Type {
	case protocol.ProbeType:
		if doc.Endpoint != src {
			return
		}
		c.mu.Lock()
		wait := c.waiting[doc.Nonce]
		c.mu.Unlock()
		select {
		case wait <- probeReply{src, env, len(data)}:
		default:
		}
	case requestType:
		nonce, err := policy.DecodeBase64URL(doc.Nonce)
		if err != nil || len(nonce) != 32 || !doc.Endpoint.Addr().IsGlobalUnicast() || doc.Endpoint.Port() == 0 {
			return
		}
		for _, old := range c.recent {
			if old == doc.Nonce {
				return
			}
		}
		c.recent[c.next] = doc.Nonce
		c.next = (c.next + 1) % len(c.recent)
		doc.Type = protocol.ProbeType
		doc.From, doc.To = doc.To, doc.From
		// Reply only to the observed source, never the embedded endpoint.
		// Padding is bounded by the received packet, so no amplification.
		_ = c.send(src, doc, len(data))
	}
}
