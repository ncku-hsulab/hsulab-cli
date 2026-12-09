package core

import (
	"context"
	"io"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// The relay accepts 20 control messages a second per carrier, burst 100, and drops the excess (PROTOCOL.md 12.21 F5).
// The daemon stays well under it: 15 a second, burst 50. Reports that replace the previous one (metrics, inventory,
// sshd status, the account ledger) are coalesced while they wait, so a burst sends only the newest of each.
const (
	controlRate       = 15
	controlBurst      = 50
	maxPendingControl = 256
)

// writeControl writes the frames from out to ctrl at the control pace until ctx ends or a write fails. While frames
// wait, at most maxPendingControl are held; past that, senders block on out.
func writeControl(ctx context.Context, ctrl io.Writer, out <-chan *controlv1.Envelope) error {
	var pending []*controlv1.Envelope
	tokens := float64(controlBurst)
	last := time.Now()
	for {
		if len(pending) == 0 {
			select {
			case <-ctx.Done():
				return nil
			case env := <-out:
				pending = coalesce(pending, env)
			}
		}
	drain:
		for len(pending) < maxPendingControl {
			select {
			case env := <-out:
				pending = coalesce(pending, env)
			default:
				break drain
			}
		}
		now := time.Now()
		tokens = min(float64(controlBurst), tokens+now.Sub(last).Seconds()*controlRate)
		last = now
		if tokens < 1 {
			wait := time.NewTimer(time.Duration((1 - tokens) / controlRate * float64(time.Second)))
			select {
			case <-ctx.Done():
				wait.Stop()
				return nil
			case <-wait.C:
			}
			continue
		}
		tokens--
		env := pending[0]
		pending = pending[1:]
		if err := WriteFrame(ctrl, env); err != nil {
			return err
		}
	}
}

// coalesce queues env, replacing a waiting report of the same replaceable kind in its place.
func coalesce(pending []*controlv1.Envelope, env *controlv1.Envelope) []*controlv1.Envelope {
	if kind := replaceableKind(env); kind != "" {
		for i, p := range pending {
			if replaceableKind(p) == kind {
				pending[i] = env
				return pending
			}
		}
	}
	return append(pending, env)
}

// replaceableKind names the reports whose newest copy replaces the older ones; "" for every other frame.
func replaceableKind(env *controlv1.Envelope) string {
	switch env.GetBody().(type) {
	case *controlv1.Envelope_Metrics:
		return "metrics"
	case *controlv1.Envelope_Inventory:
		return "inventory"
	case *controlv1.Envelope_SshdStatus:
		return "sshd_status"
	case *controlv1.Envelope_LocalAccounts:
		return "local_accounts"
	}
	return ""
}
