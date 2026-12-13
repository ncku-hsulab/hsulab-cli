//go:build connect2

package mesh

import (
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	protocol "github.com/ncku-hsulab/hsulab-connect-protocol/pkg/mesh"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// linkTraffic belongs to exactly one attachment. Count WireGuard datagrams at
// the bind boundary, including WG handshakes but excluding probes and relay
// framing. The two receive loops can run concurrently. No per-packet clocks,
// maps or locks. Only the controller reads or updates the rate baseline.
type linkTraffic struct {
	tx, rx   atomic.Uint64
	last     atomic.Uint32 // kind + 1; zero until the first successful send
	previous trafficPoint
}

type trafficPoint struct {
	at     time.Time
	tx, rx uint64
}

func (m *linkTraffic) sent(kind PathKind, size uint64) {
	path := uint32(kind) + 1
	if m.last.Load() != path {
		m.last.Store(path)
	}
	m.tx.Add(size)
}

func (m *linkTraffic) point(now time.Time) trafficPoint {
	return trafficPoint{at: now, tx: m.tx.Load(), rx: m.rx.Load()}
}

func (m *linkTraffic) sample(id string, now time.Time) *controlv1.MeshTraffic {
	path := "unknown"
	switch m.last.Load() {
	case uint32(PathLAN) + 1:
		path = "lan"
	case uint32(PathPunch) + 1:
		path = "direct"
	case uint32(PathRelay) + 1:
		path = "relay"
	}
	point := m.point(now)
	out := &controlv1.MeshTraffic{PeerId: id, Path: path, TxBytes: point.tx, RxBytes: point.rx}
	if seconds := now.Sub(m.previous.at).Seconds(); seconds > 0 && !m.previous.at.IsZero() {
		out.TxBps = float64(point.tx-m.previous.tx) / seconds
		out.RxBps = float64(point.rx-m.previous.rx) / seconds
	}
	m.previous = point
	return out
}

// SetTrafficWatch starts a new measurement interval when the map gains its
// first viewer. Never attribute traffic from an unwatched interval to it.
func (c *Controller) SetTrafficWatch(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.watchTraffic == enabled {
		return
	}
	c.watchTraffic = enabled
	if c.active == nil {
		return
	}
	n := c.active.stack.node
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	for _, r := range n.peers {
		if enabled {
			r.link.traffic.previous = r.link.traffic.point(now)
		} else {
			r.link.traffic.previous = trafficPoint{}
		}
	}
}

// MeshTraffic snapshots the currently attached peers for both system TUN and
// userspace daemons. Only signed machine UUIDs and service identities leave
// this process. No endpoint addresses, key IDs, ports or traffic history.
func (c *Controller) MeshTraffic() []*controlv1.MeshTraffic {
	c.mu.Lock()
	defer c.mu.Unlock()
	g := c.active
	if !c.watchTraffic || g == nil || g.ctx.Err() != nil {
		return nil
	}
	n := g.stack.node
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	out := make([]*controlv1.MeshTraffic, 0, len(n.peers))
	for _, r := range n.peers {
		binding := r.peer.Binding
		if r.revoked.Load() || !binding.Valid(now) {
			continue
		}
		select {
		case <-r.link.done:
			continue
		default:
		}
		id := binding.Node()
		if !protocol.EdgeIP(id).IsValid() {
			parsed, err := uuid.Parse(id)
			if err != nil || parsed == uuid.Nil || parsed.String() != id {
				continue
			}
		}
		out = append(out, r.link.traffic.sample(id, now))
	}
	return out
}
