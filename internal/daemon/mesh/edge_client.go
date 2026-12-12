//go:build connect2

package mesh

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/authz"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/clientstream"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/docs"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/identity"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/jcs"
	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
)

// EdgeClient owns one isolated outbound WireGuard stack on a shared session.
// Closing it never closes the control session or changes system networking.
type EdgeClient struct {
	stack *Userspace
	ports map[uint16]bool
	ctx   context.Context
	stop  context.CancelFunc
	done  chan struct{}
	mu    sync.Mutex
	open  map[*edgeTCP]struct{}
}

// OpenEdgeClient requires a dedicated service identity and a target, grant
// and TCP ports independently verified by the caller. Cancel ctx or close
// this client whenever the corresponding directory entry changes or expires.
func OpenEdgeClient(ctx context.Context, session transport.Session, key *keys.MeshKeys, kind string, target Enrollment, grantID string, ports []uint16) (*EdgeClient, error) {
	if session == nil || key == nil || !protocol.EdgeIP(kind).IsValid() || !target.valid() || !target.IP.Is4() ||
		target.Machine == kind || grantID == "" || len(ports) == 0 {
		return nil, errHandshake
	}
	allowed := make(map[uint16]bool)
	for _, port := range ports {
		if port == 0 || (kind == "web-terminal") != (port == clientstream.SSHPort) {
			return nil, errHandshake
		}
		allowed[port] = true
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := time.Now()
	sk, signed, err := key.EdgeBinding(kind, now)
	if err != nil {
		return nil, err
	}
	pin, err := key.Identity.PinnedKey()
	if err != nil || pin.ID == target.Pin.ID {
		return nil, errHandshake
	}
	local, err := protocol.VerifyEdgeKey(signed, pin, kind, now)
	if err != nil {
		return nil, err
	}
	activity, err := edgeActivity(kind, pin, key)
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	timeout := time.AfterFunc(clientstream.OpenTimeout, cancel)
	peer, err := exchangeEdge(life, session, signed, local, target, grantID)
	ready := timeout.Stop()
	if err != nil || !ready || life.Err() != nil {
		if peer.Stream != nil {
			_ = peer.Stream.Close()
		}
		if err == nil {
			err = life.Err()
			if err == nil {
				err = context.DeadlineExceeded
			}
		}
		cancel()
		_ = activity.Close()
		return nil, err
	}
	stack, err := OpenUserspace(local, peer, sk, activity)
	if err != nil {
		cancel()
		_ = peer.Stream.Close()
		_ = activity.Close()
		return nil, err
	}
	c := &EdgeClient{stack: stack, ports: allowed, ctx: life, stop: cancel, done: make(chan struct{}), open: make(map[*edgeTCP]struct{})}
	end := local.Expires()
	if remote := peer.Peer.Binding.Expires(); remote.Before(end) {
		end = remote
	}
	go c.watch(activity, end)
	if err := life.Err(); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// The packet filter requires a verified local policy. This empty grant list
// exists only in memory, never on the wire or in the machine directory. The
// only incoming packets accepted are tracked replies to our own connections.
func edgeActivity(kind string, pin policy.PinnedKey, key *keys.MeshKeys) (*Activity, error) {
	raw, err := jcs.Marshal(docs.Policy{Type: docs.PolicyType, Machine: kind, Version: 1, Grants: []docs.Grant{}})
	if err != nil {
		return nil, err
	}
	sig, err := policy.SignEd25519(pin, key.Identity.Ed25519Private, raw)
	if err != nil {
		return nil, err
	}
	p, err := docs.VerifyPolicy(policy.NewEnvelope(raw, sig), identity.Authority{Keys: []policy.PinnedKey{pin}}, kind, docs.Head{})
	if err != nil {
		return nil, err
	}
	target := authz.NewTarget(p, "")
	return OpenActivity("", kind, func() authz.Target { return target })
}

// Edges initiate only. Keep their reserved addresses out of the ordinary
// machine handshake and exchange only the MESH header and signed bindings.
func exchangeEdge(ctx context.Context, session transport.Session, signed policy.Envelope, local protocol.Binding, target Enrollment, grant string) (PeerStream, error) {
	var empty PeerStream
	st, err := session.OpenStream(ctx)
	if err != nil {
		return empty, err
	}
	stop := context.AfterFunc(ctx, func() { _ = st.SetDeadline(time.Now()); _ = st.Close() })
	success := false
	defer func() {
		stop()
		if !success {
			_ = st.SetDeadline(time.Now())
			_ = st.Close()
		}
	}()
	if err = st.SetDeadline(time.Now().Add(clientstream.OpenTimeout)); err != nil {
		return empty, err
	}
	h := &controlv1.StreamHeader{Kind: controlv1.StreamHeader_KIND_MESH, TargetMachineId: target.Machine, GrantId: grant}
	if err = clientstream.WriteHeader(st, h); err != nil {
		return empty, err
	}
	raw, err := signed.Canonical()
	if err != nil {
		return empty, err
	}
	if err = protocol.WriteDatagram(st, raw); err != nil {
		return empty, err
	}
	reply, err := protocol.ReadDatagram(st, make([]byte, 65535))
	if err != nil {
		return empty, err
	}
	env, err := policy.DecodeEnvelope(reply)
	if err != nil {
		return empty, errHandshake
	}
	canonical, err := env.Canonical()
	if err != nil || !bytes.Equal(reply, canonical) {
		return empty, errHandshake
	}
	now := time.Now()
	remote, err := protocol.VerifyKey(env, target.Pin, target.Machine, target.IP, now)
	if err != nil || !local.Valid(now) || local.PublicKey() == remote.PublicKey() || ctx.Err() != nil {
		return empty, errHandshake
	}
	if err = st.SetDeadline(time.Time{}); err != nil {
		return empty, err
	}
	success = true
	return PeerStream{Peer: authz.Peer{Binding: remote, Kind: "machine"}, Stream: st}, nil
}

func (c *EdgeClient) watch(activity *Activity, end time.Time) {
	defer close(c.done)
	timer := time.NewTimer(time.Until(end))
	defer timer.Stop()
	select {
	case <-c.ctx.Done():
	case <-c.stack.Done():
	case <-timer.C:
	}
	c.stop()
	c.mu.Lock()
	open := c.open
	c.open = nil
	c.mu.Unlock()
	for conn := range open {
		_ = conn.Close()
	}
	_ = c.stack.Close()
	_ = activity.Close()
}

// DialContext accepts only literal TCP destinations matching the verified
// machine address and the caller's immutable allowlist.
func (c *EdgeClient) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dst, err := netip.ParseAddrPort(address)
	if err != nil || network != "tcp" || dst.Addr() != c.stack.peer || !c.ports[dst.Port()] {
		return nil, errors.New("destination outside mesh edge scope")
	}
	if c.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	dial, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	conn, err := c.stack.DialContext(dial, network, dst.String())
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil || c.open == nil {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	result := &edgeTCP{Conn: conn, client: c}
	c.open[result] = struct{}{}
	return result, nil
}

// Done closes after all streams and the private network have been released.
func (c *EdgeClient) Done() <-chan struct{} { return c.done }

// Close interrupts dials and active connections and waits for teardown.
func (c *EdgeClient) Close() error { c.stop(); <-c.done; return nil }

type edgeTCP struct {
	net.Conn
	client *EdgeClient
}

func (c *edgeTCP) Close() error {
	c.client.mu.Lock()
	delete(c.client.open, c)
	c.client.mu.Unlock()
	return c.Conn.Close()
}

func (c *edgeTCP) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.Close()
}
