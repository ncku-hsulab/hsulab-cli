//go:build connect2

package mesh

import "time"

// One host interface serves every peer. Raising its MTU is safe only when
// every active path has separately passed the signed full-size LAN probe.
type meshMTUDevice interface {
	setMeshMTU(int) error
}

func (n *Node) pathMTU(now time.Time) int {
	if len(n.peers) == 0 {
		return 1280
	}
	for _, peer := range n.peers {
		s := peer.link.direct.Selector
		if s == nil || peer.revoked.Load() {
			return 1280
		}
		path, ok := s.Current(now)
		if !ok || path.Kind != PathLAN || path.MTU != 1420 {
			return 1280
		}
	}
	return 1420
}

// The platform owns the ephemeral interface. Never change a physical NIC.
// Sampling also catches expired proofs when no packets are flowing.
func (n *Node) watchMTU() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var retry time.Time
	for {
		select {
		case <-n.done:
			return
		case now := <-tick.C:
			if now.Before(retry) {
				continue
			}
			n.mu.Lock()
			select {
			case <-n.done:
				n.mu.Unlock()
				return
			default:
			}
			if err := n.applyMTU(n.pathMTU(time.Now())); err != nil {
				retry = time.Now().Add(PathProbeInterval)
			}
			n.mu.Unlock()
		}
	}
}

// Caller holds n.mu. A timeout can leave the actual MTU unknown, so restore
// the conservative value before admitting a new peer or trying to raise it.
func (n *Node) applyMTU(want int) error {
	if n.mtuDevice == nil || n.mtu == want {
		return nil
	}
	if n.mtu == 0 {
		want = 1280
	}
	if err := n.mtuDevice.setMeshMTU(want); err != nil {
		n.mtu = 0
		return err
	}
	n.mtu = want
	return nil
}
