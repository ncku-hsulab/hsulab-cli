package core

import (
	"context"
	"strings"
	"testing"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/metrics"
)

type meshReporter struct {
	watching bool
	row      *controlv1.MeshTraffic
}

func (*meshReporter) StartSession(context.Context, transport.Session) func() { return func() {} }
func (*meshReporter) HandleControl(*controlv1.Envelope) error                { return nil }
func (m *meshReporter) SetTrafficWatch(enabled bool)                         { m.watching = enabled }

func (m *meshReporter) MeshTraffic() []*controlv1.MeshTraffic {
	if !m.watching {
		return nil
	}
	return []*controlv1.MeshTraffic{m.row}
}

func TestMeshTrafficReporting(t *testing.T) {
	m := &meshReporter{row: &controlv1.MeshTraffic{PeerId: "gateway", Path: "relay", TxBytes: 256}}
	d := New(Deps{Mesh: m, Sampler: metrics.NewSampler()})
	out := make(chan *controlv1.Envelope, 1)
	check := func(interval uint32, watch, want bool) {
		t.Helper()
		mode := &controlv1.MetricsMode{IntervalMs: interval, MeshWatch: watch}
		if done, err := d.handle(t.Context(), &controlv1.Envelope{Body: &controlv1.Envelope_MetricsMode{MetricsMode: mode}}, nil, nil); done || err != nil {
			t.Fatal("mode rejected", err)
		}
		d.sendMetrics(out, &controlv1.Metrics{CpuPercent: 12})
		sample := (<-out).GetMetrics()
		if sample.CpuPercent != 12 || (len(sample.MeshTraffic) > 0) != want {
			t.Fatalf("interval=%d watch=%t rows=%d", interval, watch, len(sample.MeshTraffic))
		}
	}
	check(2000, false, false)
	check(2000, true, true)
	check(2000, false, false)
	check(60000, true, false)
	m.row = &controlv1.MeshTraffic{PeerId: strings.Repeat("x", MaxFrame)}
	check(2000, true, false)
}
