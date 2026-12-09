package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"testing"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// frameCounter counts the frames written to it.
type frameCounter struct {
	mu     sync.Mutex
	frames int
	buf    bytes.Buffer
}

func (c *frameCounter) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf.Write(p)
	for c.buf.Len() >= 4 {
		n := int(binary.BigEndian.Uint32(c.buf.Bytes()[:4]))
		if c.buf.Len() < 4+n {
			break
		}
		c.buf.Next(4 + n)
		c.frames++
	}
	return len(p), nil
}

func (c *frameCounter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.frames
}

// A flood of control messages leaves at most the burst plus the rate in the first second, under the relay's 20 a
// second (PROTOCOL.md 12.21 F5); none is lost.
func TestControlPaceStaysUnderRelayLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan *controlv1.Envelope, 64)
	w := &frameCounter{}
	go func() { _ = writeControl(ctx, w, out) }()
	const n = 120
	go func() {
		for range n {
			out <- &controlv1.Envelope{Body: &controlv1.Envelope_Ping{Ping: &controlv1.Ping{}}}
		}
	}()
	time.Sleep(time.Second)
	if got := w.count(); got > controlBurst+controlRate+2 || got < controlBurst {
		t.Fatalf("frames in the first second = %d", got)
	}
	deadline := time.Now().Add(10 * time.Second)
	for w.count() < n {
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d frames were sent", w.count(), n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Waiting reports of a replaceable kind are coalesced to the newest; other frames keep their order.
func TestCoalesceKeepsNewestReport(t *testing.T) {
	var q []*controlv1.Envelope
	ping := &controlv1.Envelope{Body: &controlv1.Envelope_Ping{Ping: &controlv1.Ping{}}}
	m1 := &controlv1.Envelope{Body: &controlv1.Envelope_Metrics{Metrics: &controlv1.Metrics{}}}
	m2 := &controlv1.Envelope{Body: &controlv1.Envelope_Metrics{Metrics: &controlv1.Metrics{}}}
	q = coalesce(q, m1)
	q = coalesce(q, ping)
	q = coalesce(q, m2)
	q = coalesce(q, ping)
	if len(q) != 3 || q[0] != m2 || q[1] != ping || q[2] != ping {
		t.Fatalf("queue = %v", q)
	}
}
