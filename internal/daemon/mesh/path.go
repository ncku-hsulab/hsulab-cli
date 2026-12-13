//go:build connect2

package mesh

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

const PathProbeInterval = 25 * time.Second

type PathKind uint8

const (
	PathLAN PathKind = iota
	PathPunch
	PathRelay
)

// Path describes an underlay route for one WireGuard peer, never a new WG endpoint.
type Path struct {
	Kind     PathKind
	Endpoint netip.AddrPort
	MTU      int
	proof    *protocol.Challenge
}

type candidate struct {
	pending  *protocol.Challenge
	deadline time.Time
	path     Path
	until    time.Time
}

// PathSelector belongs to one fixed pair of verified bindings. The peer's
// enrollment pin must come from the same trusted directory as its binding.
type PathSelector struct {
	mu             sync.Mutex
	local, peer    protocol.Binding
	pin            policy.PinnedKey
	direct         [PathRelay]candidate
	revoked        bool
	directDisabled bool
}

func NewPathSelector(local, peer protocol.Binding, pin policy.PinnedKey) *PathSelector {
	pin.Public = slices.Clone(pin.Public)
	return &PathSelector{local: local, peer: peer, pin: pin}
}

func (s *PathSelector) live(now time.Time) bool {
	return !s.revoked && s.local.Valid(now) && s.peer.Valid(now) && s.local.Node() != s.peer.Node()
}

func (s *PathSelector) Revoke() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = true
	clear(s.direct[:])
}

// BeginProbe replaces only the outstanding challenge. Call every PathProbeInterval
// with a local deadline and a candidate from authenticated discovery.
func (s *PathSelector) BeginProbe(kind PathKind, ep netip.AddrPort, now, deadline time.Time) (protocol.Probe, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kind >= PathRelay || s.directDisabled || !s.live(now) || !deadline.After(now) || deadline.Sub(now) > PathProbeInterval ||
		!ep.Addr().IsGlobalUnicast() || ep.Port() == 0 {
		return protocol.Probe{}, false
	}
	c := &s.direct[kind]
	c.pending = protocol.NewChallenge(s.peer.Node(), s.local.Node(), ep, deadline)
	c.deadline = deadline
	if deadline.Before(c.until) {
		c.until = deadline
	}
	return c.pending.Request(), true
}

// AcceptProbe also checks the actual datagram source. Never hold the packet
// routing lock across signature verification.
func (s *PathSelector) AcceptProbe(kind PathKind, source netip.AddrPort, env policy.Envelope, now time.Time) bool {
	if kind >= PathRelay {
		return false
	}
	s.mu.Lock()
	c := &s.direct[kind]
	pending := c.pending
	s.mu.Unlock()
	if pending == nil || source != pending.Request().Endpoint || !pending.Accept(env, s.pin, now) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(now) || c.pending != pending {
		return false
	}
	mtu := 1280
	if c.path.Endpoint == source && now.Before(c.until) {
		mtu = c.path.MTU
	}
	c.path = Path{Kind: kind, Endpoint: source, MTU: mtu, proof: pending}
	c.pending = nil
	// Keep the route through the next scheduled probe, but never beyond its timeout.
	c.until = c.deadline.Add(PathProbeInterval)
	return true
}

// Current returns false when even the relay must not be used.
func (s *PathSelector) Current(now time.Time) (Path, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(now) {
		return Path{}, false
	}
	for i := range s.direct {
		c := &s.direct[i]
		if now.Before(c.until) {
			return c.path, true
		}
	}
	return Path{Kind: PathRelay, MTU: 1280}, true
}

// ConfirmLANMTU records a separate successful negotiation on this exact path.
// A signed reachability probe alone does not attest a packet size.
func (s *PathSelector) ConfirmLANMTU(p Path, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &s.direct[PathLAN]
	if !s.live(now) || !now.Before(c.until) || p.proof == nil || p.proof != c.path.proof {
		return false
	}
	c.path.MTU = 1420
	return true
}

// Fail ignores delayed errors for a path that has since been reverified.
func (s *PathSelector) Fail(p Path) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.Kind < PathRelay && p.proof != nil && s.direct[p.Kind].path.proof == p.proof {
		s.direct[p.Kind].path = Path{}
		s.direct[p.Kind].until = time.Time{}
	}
}

// Send retries the same WireGuard ciphertext on the next usable route.
// The returned kind describes the successful write, including a fallback.
func (s *PathSelector) Send(packet []byte, direct func(netip.AddrPort, []byte) error, relay func([]byte) error) (PathKind, error) {
	for {
		p, ok := s.Current(time.Now())
		if !ok {
			return 0, net.ErrClosed
		}
		if p.Kind == PathRelay {
			return PathRelay, relay(packet)
		}
		if err := direct(p.Endpoint, packet); err == nil {
			return p.Kind, nil
		}
		s.Fail(p)
	}
}

// Peers can prefer different paths. Accept either authenticated source until
// its own deadline, without promoting it from incoming WireGuard data alone.
func (s *PathSelector) accepts(src netip.AddrPort, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.live(now) {
		return false
	}
	for i := range s.direct {
		c := &s.direct[i]
		if now.Before(c.until) && c.path.Endpoint == src {
			return true
		}
	}
	return false
}

func (s *PathSelector) disableDirect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.directDisabled = true
	clear(s.direct[:])
}
