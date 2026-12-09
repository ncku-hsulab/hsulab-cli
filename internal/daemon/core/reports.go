package core

import (
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"google.golang.org/protobuf/proto"
)

// Reports about the machine travel as signed machine reports (hsulab.machine-report/1, Envelope.machine_report,
// protocol v0.11.3). The body of each report is the legacy control message of its kind, which Connect decodes and
// applies. The signer numbers reports in the order they are sent.

// Bounds of one sshd_status report: a longer list is cut, not refused (the same bounds Connect has always applied).
const (
	maxSshdAccounts  = 256
	maxLoginAccounts = 200
)

// sendReport signs and sends one machine report carrying msg. Without a signer nothing is sent: the report is dropped
// and logged, since the unsigned frames are no longer sent.
func (d *Daemon) sendReport(send func(*controlv1.Envelope), kind string, msg proto.Message) {
	if d.deps.Reports == nil {
		d.deps.Log.Warn("machine report not sent: no signer", "kind", kind)
		return
	}
	if err := d.deps.Reports.Send(send, kind, msg); err != nil {
		d.deps.Log.Warn("machine report not sent", "kind", kind, "error", err.Error())
	}
}

// sshdReport is the sshd status with its lists cut at their bounds and empty names dropped.
func sshdReport(st *controlv1.SshdStatus) *controlv1.SshdStatus {
	out := &controlv1.SshdStatus{
		Listening: st.GetListening(), HostKeys: st.GetHostKeys(), LoginAccountsReported: st.GetLoginAccountsReported(),
	}
	for _, a := range st.GetAccounts() {
		if a == nil || a.GetUsername() == "" {
			continue
		}
		if len(out.Accounts) == maxSshdAccounts {
			break
		}
		out.Accounts = append(out.Accounts, a)
	}
	for _, name := range st.GetLoginAccounts() {
		if len(out.LoginAccounts) == maxLoginAccounts {
			break
		}
		if name != "" {
			out.LoginAccounts = append(out.LoginAccounts, name)
		}
	}
	return out
}

// sendMetrics signs a metrics sample and queues it on out. A full queue drops the sample; the next one is 2 s or
// 60 s away, and the number it would have used is simply skipped.
func (d *Daemon) sendMetrics(out chan<- *controlv1.Envelope, msg *controlv1.Metrics) {
	if d.deps.Reports == nil {
		d.deps.Log.Warn("machine report not sent: no signer", "kind", "metrics")
		return
	}
	err := d.deps.Reports.Send(func(env *controlv1.Envelope) {
		select {
		case out <- env:
		default:
		}
	}, "metrics", msg)
	if err != nil {
		d.deps.Log.Warn("machine report not sent", "kind", "metrics", "error", err.Error())
	}
}
