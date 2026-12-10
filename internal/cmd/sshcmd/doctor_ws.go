package sshcmd

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// webSocketProber is the protocol dialer's WebSocket trace; test dialers without it use the plain probe.
type webSocketProber interface {
	WebSocketProbeContext(context.Context, func(string, time.Duration, string, int, error)) (context.Context, context.CancelFunc)
}

func isWebSocket(kind transport.Kind) bool {
	return kind == transport.KindWS || kind == transport.KindWSTunnel
}

func probeWebSocket(ctx context.Context, e Env, n doctorNet, tracer webSocketProber, conf *tls.Config, info *DoctorTransport) []DoctorStage {
	kind := info.Transport
	addr := transportAddr(e.Relay, kind)
	host, _, _ := net.SplitHostPort(addr)
	stages := make(map[string]DoctorStage)
	skip := dmsg.T("dr_earlier_failed")
	switch {
	case addr == "":
		skip = dmsg.T("dr_no_address")
	case conf == nil:
		skip = dmsg.T("dr_no_device")
	default:
		// net/http can report cancellation before its dial goroutine has unwound.
		var mu sync.Mutex
		finished := false
		pending := make(map[string]time.Time)
		proxy, status := info.Proxy, 0
		ctx, cancel := tracer.WebSocketProbeContext(ctx, func(name string, elapsed time.Duration, detail string, httpStatus int, err error) {
			mu.Lock()
			defer mu.Unlock()
			if finished {
				return
			}
			if name == "proxy" {
				proxy = detail
				return
			}
			if elapsed < 0 {
				pending[name] = time.Now()
				return
			}
			delete(pending, name)
			s := doctorStage(name, kind, host, proxy, elapsed, err)
			if name == StageTLS && detail != "" {
				s.IssuerCN = detail
				if err == nil {
					s.Detail = "issuer: " + detail
				}
			}
			if name == StageWSUpgrade {
				status = httpStatus
			}
			stages[name] = s
		})
		defer cancel()
		sess, err := e.Dialer.Dial(ctx, e.Relay, transport.DialOptions{TLSConfig: conf, Force: kind})
		mu.Lock()
		if err != nil {
			for name, start := range pending {
				stages[name] = doctorStage(name, kind, host, proxy, time.Since(start), err)
			}
			if len(stages) == 0 {
				name := StageSocket
				if proxy != "" {
					name = StageProxyConnect
				}
				stages[name] = doctorStage(name, kind, host, proxy, 0, err)
			}
		}
		info.Proxy, info.HTTPStatus = proxy, status
		finished = true
		mu.Unlock()
		if err == nil {
			defer func() { _ = sess.Close() }()
			start := time.Now()
			err := n.hello(ctx, sess)
			stages[StageRelayHello] = doctorStage(StageRelayHello, kind, host, info.Proxy, time.Since(start), err)
		}
		return webSocketStages(*info, stages, skip)
	}
	return webSocketStages(*info, stages, skip)
}

func webSocketStages(info DoctorTransport, observed map[string]DoctorStage, skip string) []DoctorStage {
	socket := StageSocket
	if info.Proxy != "" {
		socket = StageProxyConnect
	}
	names := []string{StageDNS, socket, StageTLS, StageWSUpgrade}
	if info.Transport == transport.KindWSTunnel {
		names = append(names, StageInnerTLS)
	}
	names = append(names, StageRelayHello)
	out := make([]DoctorStage, 0, len(names))
	failed := false
	for _, name := range names {
		s, ok := observed[name]
		if failed || !ok {
			hint := skip
			if name == StageDNS && !failed && len(observed) != 0 {
				hint = dmsg.T("dr_dns_not_needed")
				if info.Proxy != "" {
					hint = dmsg.T("dr_via_proxy", info.Proxy)
				}
			}
			s = DoctorStage{Stage: name, Code: CodeSkipped, Hint: hint}
		}
		failed = failed || (s.Code != CodeOK && s.Code != CodeSkipped)
		s.Transport = string(info.Transport)
		out = append(out, s)
	}
	return out
}
