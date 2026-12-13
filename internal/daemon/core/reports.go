package core

import (
	"fmt"

	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
	"google.golang.org/protobuf/proto"
)

// Reports about the machine travel as plain control frames over the mTLS machine connection (protocol v0.15.0). The
// relay knows the machine from the connection, so a report carries no signature of its own.

// Bounds of one sshd_status report: a longer list is cut, not refused (the same bounds Connect has always applied).
const (
	maxSshdAccounts  = 256
	maxLoginAccounts = 200
)

// sendReport sends one machine report: msg in its own control frame.
func (d *Daemon) sendReport(send func(*controlv1.Envelope), msg proto.Message) {
	env := reportEnvelope(msg)
	if env == nil {
		d.deps.Log.Warn("machine report not sent: unknown kind", "type", fmt.Sprintf("%T", msg))
		return
	}
	send(env)
}

// reportEnvelope wraps a report message in its control frame, or returns nil for a message that is not a report.
func reportEnvelope(msg proto.Message) *controlv1.Envelope {
	switch m := msg.(type) {
	case *controlv1.Hello:
		return &controlv1.Envelope{Body: &controlv1.Envelope_Hello{Hello: m}}
	case *controlv1.Inventory:
		return &controlv1.Envelope{Body: &controlv1.Envelope_Inventory{Inventory: m}}
	case *controlv1.Metrics:
		return &controlv1.Envelope{Body: &controlv1.Envelope_Metrics{Metrics: m}}
	case *controlv1.RouteState:
		return &controlv1.Envelope{Body: &controlv1.Envelope_RouteState{RouteState: m}}
	case *controlv1.CommandResult:
		return &controlv1.Envelope{Body: &controlv1.Envelope_CommandResult{CommandResult: m}}
	case *controlv1.PolicyResult:
		return &controlv1.Envelope{Body: &controlv1.Envelope_PolicyResult{PolicyResult: m}}
	case *controlv1.LocalAccounts:
		return &controlv1.Envelope{Body: &controlv1.Envelope_LocalAccounts{LocalAccounts: m}}
	case *controlv1.AccountRemovalResult:
		return &controlv1.Envelope{Body: &controlv1.Envelope_AccountRemovalResult{AccountRemovalResult: m}}
	case *controlv1.AccountCreateResult:
		return &controlv1.Envelope{Body: &controlv1.Envelope_AccountCreateResult{AccountCreateResult: m}}
	case *controlv1.SshdStatus:
		return &controlv1.Envelope{Body: &controlv1.Envelope_SshdStatus{SshdStatus: m}}
	}
	return nil
}

// sshdReport is the sshd status with its lists cut at their bounds and empty names dropped.
func sshdReport(st *controlv1.SshdStatus) *controlv1.SshdStatus {
	out := &controlv1.SshdStatus{
		Listening: st.GetListening(), HostKeys: st.GetHostKeys(), LoginAccountsReported: st.GetLoginAccountsReported(),
		RootLogin: st.GetRootLogin(),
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

// sendMetrics queues a metrics sample on out. A full queue drops the sample; the next one is 2 s or 60 s away.
func (d *Daemon) sendMetrics(out chan<- *controlv1.Envelope, msg *controlv1.Metrics) {
	env := reportEnvelope(msg)
	if d.deps.Mesh != nil {
		msg.MeshTraffic = d.deps.Mesh.MeshTraffic()
		// Telemetry must never disconnect a control session or drop the
		// regular machine sample when a report exceeds the framing budget.
		if len(msg.MeshTraffic) != 0 && proto.Size(env) > MaxFrame {
			msg.MeshTraffic = nil
		}
	}
	select {
	case out <- env:
	default:
	}
}
