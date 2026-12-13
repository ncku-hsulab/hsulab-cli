//go:build connect2

package mesh

import (
	"context"
	"net/netip"
	"sync"
	"time"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

// ProbeCandidates is an authenticated discovery snapshot for one peer.
// An absent endpoint withdraws that route. Never derive it from WG packets.
type ProbeCandidates struct {
	LAN, Punch netip.AddrPort
}

// ProbeExchange sends a challenge and reports the actual UDP source and size
// of the reply. A nonzero size requests an exact-size round trip. Implementations
// must honor cancellation and support simultaneous LAN and punched probes.
type ProbeExchange func(context.Context, protocol.Probe, int) (netip.AddrPort, policy.Envelope, int, error)

const probeTimeout = 3 * time.Second

// RunProbes owns one selector's direct routes. Probe both candidates together:
// a silent LAN must not delay the first punched packet. Never disturb the
// independent relay or recreate the WireGuard session when a route changes.
func (s *PathSelector) RunProbes(ctx context.Context, candidates func() ProbeCandidates, exchange ProbeExchange) {
	defer s.disableDirect()
	ticks := time.NewTicker(PathProbeInterval)
	defer ticks.Stop()
	for ctx.Err() == nil {
		if _, ok := s.Current(time.Now()); !ok {
			return
		}
		s.probeRound(ctx, candidates(), exchange)
		select {
		case <-ctx.Done():
			return
		case <-ticks.C:
		}
	}
}

func (s *PathSelector) probeRound(ctx context.Context, endpoints ProbeCandidates, exchange ProbeExchange) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var workers sync.WaitGroup
	for kind, ep := range [PathRelay]netip.AddrPort{endpoints.LAN, endpoints.Punch} {
		k := PathKind(kind)
		s.mu.Lock()
		if c := &s.direct[k]; c.path.Endpoint != ep || !ep.IsValid() {
			*c = candidate{}
		}
		s.mu.Unlock()
		req, ok := s.BeginProbe(k, ep, time.Now(), deadline)
		if !ok {
			continue
		}
		workers.Go(func() {
			src, env, _, err := exchange(ctx, req, 0)
			if err != nil || ctx.Err() != nil || !s.AcceptProbe(k, src, env, time.Now()) {
				s.dropUnanswered(k, req)
				return
			}
			if k == PathLAN {
				s.checkSize(ctx, exchange, deadline)
			}
		})
	}
	workers.Wait()
}

func (s *PathSelector) dropUnanswered(kind PathKind, req protocol.Probe) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &s.direct[kind]
	if c.pending != nil && c.pending.Request() == req {
		*c = candidate{}
	}
}

// A fresh nonce separates the size check from the ordinary reachability proof.
// Keep the route at 1280 when the larger round trip fails or is truncated.
func (s *PathSelector) checkSize(ctx context.Context, exchange ProbeExchange, deadline time.Time) {
	p, ok := s.Current(time.Now())
	if !ok || p.Kind != PathLAN {
		return
	}
	size := 1500 - 20 - 8 // IPv4 and UDP headers
	if p.Endpoint.Addr().Is6() {
		size = 1500 - 40 - 8
	}
	ch := protocol.NewChallenge(s.peer.Node(), s.local.Node(), p.Endpoint, deadline)
	src, reply, n, err := exchange(ctx, ch.Request(), size)
	now := time.Now()
	if err == nil && ctx.Err() == nil && src == p.Endpoint && n == size && ch.Accept(reply, s.pin, now) {
		s.ConfirmLANMTU(p, now)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if current := &s.direct[PathLAN].path; current.proof == p.proof {
		current.MTU = 1280
	}
}
