package core

import (
	"context"
	"strings"
	"time"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// hostKeysCheckInterval is how often the host keys are read again. sshd creates them when it is first
// turned on (macOS Remote Login, a fresh openssh-server), which is usually after hsulabd started.
var hostKeysCheckInterval = time.Minute

// hostKeysWatch reports the signed host keys at session start and again whenever the set of keys
// changes, so a machine whose sshd is turned on later becomes reachable without a restart. A failure
// is logged when it first occurs, not every minute.
func (d *Daemon) hostKeysWatch(ctx context.Context, send func(*controlv1.Envelope)) {
	if d.deps.HostKeys == nil {
		return
	}
	var sent, lastErr string
	check := func() {
		hk, err := d.deps.HostKeys(ctx)
		if err != nil || hk == nil {
			if e := errString(err); e != lastErr {
				lastErr = e
				d.deps.Log.Info("host keys not reported", "error", e)
			}
			return
		}
		lastErr = ""
		if fp := hostKeySet(hk); fp != sent {
			sent = fp
			send(&controlv1.Envelope{Body: &controlv1.Envelope_HostKeys{HostKeys: hk}})
		}
	}
	check()
	ticker := time.NewTicker(hostKeysCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check()
		}
	}
}

// hostKeySet identifies the keys of a report, without its signature or issue time.
func hostKeySet(hk *controlv1.HostKeys) string {
	var b strings.Builder
	for _, k := range hk.GetKeys() {
		b.WriteString(k.GetAlgorithm() + " " + k.GetPublicKey() + "\n")
	}
	return b.String()
}
