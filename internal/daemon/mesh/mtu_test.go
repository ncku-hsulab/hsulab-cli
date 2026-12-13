//go:build connect2

package mesh

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
)

type mtuRecorder struct {
	writes []int
	fail   bool
}

func (r *mtuRecorder) setMeshMTU(value int) error {
	r.writes = append(r.writes, value)
	if r.fail {
		return errors.New("timeout")
	}
	return nil
}

func TestMeshSharedMTU(t *testing.T) {
	a, b := makeEndpoint(t, "a", "10.77.1.1"), makeEndpoint(t, "b", "10.77.1.2")
	s := NewPathSelector(a.peer.Binding, b.peer.Binding, policy.PinnedKey{})
	now := time.Now()
	s.direct[PathLAN] = candidate{path: Path{Kind: PathLAN, MTU: 1420}, until: now.Add(time.Second)}
	rec := new(mtuRecorder)
	n := &Node{mtuDevice: rec, mtu: 1280, peers: map[netip.Addr]*remote{b.peer.Binding.Address(): {link: &link{direct: Direct{Selector: s}}}}}
	syncMTU := func(at time.Time) {
		t.Helper()
		if err := n.applyMTU(n.pathMTU(at)); err != nil {
			t.Fatal(err)
		}
	}
	syncMTU(now)
	syncMTU(now)
	other := netip.MustParseAddr("10.77.1.3")
	n.peers[other] = &remote{link: &link{}}
	syncMTU(now)
	delete(n.peers, other)
	syncMTU(now)
	syncMTU(now.Add(time.Second))
	rec.fail = true
	if n.applyMTU(1420) == nil {
		t.Fatal("ignored failed update")
	}
	rec.fail = false
	syncMTU(now)
	if !slices.Equal(rec.writes, []int{1420, 1280, 1420, 1280, 1420, 1280}) {
		t.Fatal(rec.writes)
	}
}
