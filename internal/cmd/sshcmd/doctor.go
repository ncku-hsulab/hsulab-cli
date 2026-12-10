package sshcmd

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/forward"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// Doctor stages, in the order a connection passes them (`hsulab connect doctor`). The names and codes are a
// stable contract of the JSON output.
const (
	StageDNS          = "dns"
	StageSocket       = "socket"
	StageProxyConnect = "proxy_connect"
	StageTLS          = "tls"
	StageWSUpgrade    = "ws_upgrade"
	StageInnerTLS     = "inner_tls"
	StageRelayHello   = "relay_hello"
	StageTargetTunnel = "target_tunnel"
	StageSSHLogin     = "ssh_login"
)

// Doctor codes that are not failures.
const (
	CodeOK      = "ok"
	CodeSkipped = "skipped"
)

// Doctor route values that are not a relay transport: the stage went through hsulabd or this computer's own sshd.
const (
	viaDaemon = "hsulabd"
	viaLocal  = "local"
)

// DoctorStage is one stage of one transport. Code is "ok", "skipped" (the stage did not run, Hint says why)
// or a stable failure code. Detail is the underlying error text, without credentials.
type DoctorStage struct {
	Stage     string `json:"stage"`
	Transport string `json:"transport"`
	Code      string `json:"code"`
	ElapsedMS int64  `json:"elapsed_ms"`
	Hint      string `json:"hint"`
	Detail    string `json:"detail,omitempty"`
	IssuerCN  string `json:"issuer_cn,omitempty"`
}

// DoctorReport is the result of `hsulab connect doctor`. Result is "ok" or the code of the stage that stops
// a connection; Stages hold every transport's stages, then the target's.
type DoctorReport struct {
	Relay   string `json:"relay"`
	Machine string `json:"machine,omitempty"`
	// Route is how ssh would reach the machine: direct, hsulabd or local (empty without a machine).
	Route string `json:"route,omitempty"`
	// Proxy is the HTTPS proxy the WebSocket goes through (host:port only), when the environment sets one.
	Proxy      string            `json:"proxy,omitempty"`
	Transports []DoctorTransport `json:"transports"`
	Stages     []DoctorStage     `json:"stages"`
	Result     string            `json:"result"`
	Hint       string            `json:"hint"`
}

// DoctorTransport reports the route and HTTP upgrade status for one relay transport.
type DoctorTransport struct {
	Transport  transport.Kind `json:"transport"`
	Proxy      string         `json:"proxy"`
	HTTPStatus int            `json:"http_status,omitempty"`
}

// OK reports whether nothing failed.
func (r DoctorReport) OK() bool { return r.Result == CodeOK }

// doctorNet is what the doctor reaches the network through. The zero value is the real network; tests
// replace single parts.
type doctorNet struct {
	lookup  func(ctx context.Context, host string) ([]string, error)
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsDial func(ctx context.Context, addr string, conf *tls.Config) (*tls.ConnectionState, error)
	proxy   func(u *url.URL) (*url.URL, error)
	hello   func(ctx context.Context, sess transport.Session) error
	openSSH func(ctx context.Context, sess transport.Session, self forward.Self, m Machine, account string) (io.ReadWriteCloser, error)
	// banner is how long the doctor waits for sshd's first line.
	banner time.Duration
}

// stageTimeout bounds DNS and the socket stage; the relay dial keeps its own race budget.
const stageTimeout = 5 * time.Second

func (n doctorNet) withDefaults() doctorNet {
	if n.lookup == nil {
		n.lookup = net.DefaultResolver.LookupHost
	}
	if n.dial == nil {
		n.dial = (&net.Dialer{}).DialContext
	}
	if n.tlsDial == nil {
		n.tlsDial = func(ctx context.Context, addr string, conf *tls.Config) (*tls.ConnectionState, error) {
			d := tls.Dialer{Config: conf}
			c, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			st := c.(*tls.Conn).ConnectionState()
			_ = c.Close()
			return &st, nil
		}
	}
	if n.proxy == nil {
		n.proxy = func(u *url.URL) (*url.URL, error) { return http.ProxyFromEnvironment(&http.Request{URL: u}) }
	}
	if n.hello == nil {
		n.hello = relayHello
	}
	if n.openSSH == nil {
		n.openSSH = func(ctx context.Context, sess transport.Session, self forward.Self, m Machine, account string) (io.ReadWriteCloser, error) {
			return forward.OpenSSHStream(ctx, sess, self, m.ID, m.GrantID, account, m.NoiseKey)
		}
	}
	if n.banner <= 0 {
		n.banner = 5 * time.Second
	}
	return n
}

// Doctor diagnoses where a connection stops: for each relay transport (QUIC, TCP, WebSocket) DNS, the socket,
// TLS, the WebSocket upgrade and the relay's Hello; then, with a machine, the tunnel through the normal
// transport race and sshd's answer. It only reads: it signs nothing, writes no file, changes no policy or
// mount, does not log in, and never turns TLS or host-key verification off.
func Doctor(ctx context.Context, e Env, machine string) DoctorReport {
	n := e.doctor.withDefaults()
	rep := DoctorReport{Relay: e.Relay.Host, Machine: machine}
	now := e.Now
	if now == nil {
		now = time.Now
	}
	var tlsConf *tls.Config
	var dev Device
	devErr := errors.New("no device")
	if e.Device != nil {
		if dev, devErr = e.Device(); devErr == nil {
			tlsConf, devErr = dev.TLSConfig(now())
		}
	}
	if devErr != nil {
		debugf("hsulab connect doctor: device: %v", devErr)
		tlsConf = nil
	}
	kinds := []transport.Kind{transport.KindQUIC, transport.KindTCP, transport.KindWS, transport.KindWSTunnel}
	per := make([][]DoctorStage, len(kinds))
	rep.Transports = make([]DoctorTransport, len(kinds))
	var wg sync.WaitGroup
	for i, k := range kinds {
		wg.Go(func() {
			info := DoctorTransport{Transport: k}
			if isWebSocket(k) {
				info.Proxy = wsProxyFor(n, e.Relay, k)
			}
			if tracer, ok := e.Dialer.(webSocketProber); ok && isWebSocket(k) {
				per[i] = probeWebSocket(ctx, e, n, tracer, tlsConf, &info)
			} else {
				per[i] = probeTransport(ctx, e, n, k, tlsConf, &info)
			}
			rep.Transports[i] = info
		})
	}
	wg.Wait()
	rep.Proxy = cmp.Or(rep.Transports[2].Proxy, rep.Transports[3].Proxy)
	relayOK := false
	for _, stages := range per {
		rep.Stages = append(rep.Stages, stages...)
		if last := stages[len(stages)-1]; last.Stage == StageRelayHello && last.Code == CodeOK {
			relayOK = true
		}
	}

	target := targetStages(ctx, e, n, machine, dev, tlsConf, &rep)
	rep.Stages = append(rep.Stages, target...)

	rep.Result, rep.Hint = CodeOK, dmsg.T("dr_ok")
	switch {
	case machine != "":
		// The machine's path decides: through hsulabd or this computer's own sshd the relay transports above
		// are not on it.
		for _, s := range target {
			if s.Code != CodeOK && s.Code != CodeSkipped {
				rep.Result, rep.Hint = s.Code, s.Hint
				break
			}
		}
	case tlsConf == nil:
		rep.Result, rep.Hint = "device_not_ready", dmsg.T("dr_no_device")
	case !relayOK:
		rep.Result, rep.Hint = "relay_unreachable", dmsg.T("dr_relay_unreachable")
	}
	return rep
}

// wsProxyFor returns the proxy host:port net/http uses for the WebSocket URL, "" without one. Userinfo is never
// returned.
func wsProxyFor(n doctorNet, target transport.Target, kind transport.Kind) string {
	wsURL := target.WSURL
	if kind == transport.KindWSTunnel {
		wsURL = target.TunnelURL
	}
	u, err := url.Parse(wsURL)
	if err != nil || wsURL == "" {
		return ""
	}
	// The WebSocket library sends the upgrade as an https request, so the HTTPS proxy settings apply.
	h := *u
	switch h.Scheme {
	case "wss":
		h.Scheme = "https"
	case "ws":
		h.Scheme = "http"
	}
	p, err := n.proxy(&h)
	if err != nil || p == nil {
		return ""
	}
	return p.Host
}

// probeTransport runs one transport's stages. A stage after a failed one is skipped.
func probeTransport(ctx context.Context, e Env, n doctorNet, kind transport.Kind, tlsConf *tls.Config, info *DoctorTransport) []DoctorStage {
	k, wsProxy := string(kind), info.Proxy
	var stages []DoctorStage
	add := func(s DoctorStage) bool {
		s.Transport = k
		stages = append(stages, s)
		return s.Code == CodeOK
	}
	isWS := isWebSocket(kind)
	names := []string{StageDNS, StageSocket, StageTLS}
	if isWS {
		names = append(names, StageWSUpgrade)
	}
	names = append(names, StageRelayHello)
	skipRest := func(hint string) []DoctorStage {
		for _, name := range names[len(stages):] {
			stages = append(stages, DoctorStage{Stage: name, Transport: k, Code: CodeSkipped, Hint: hint})
		}
		return stages
	}

	addr := transportAddr(e.Relay, kind)
	if addr == "" {
		return skipRest(dmsg.T("dr_no_address"))
	}
	host, _, _ := net.SplitHostPort(addr)
	proxied := isWS && wsProxy != ""
	if proxied {
		hint := dmsg.T("dr_via_proxy", wsProxy)
		add(DoctorStage{Stage: StageDNS, Code: CodeSkipped, Hint: hint})
		add(DoctorStage{Stage: StageSocket, Code: CodeSkipped, Hint: hint})
	} else {
		if !add(runStage(ctx, StageDNS, kind, host, func(ctx context.Context) error {
			_, err := n.lookup(ctx, host)
			return err
		})) {
			return skipRest(dmsg.T("dr_earlier_failed"))
		}
		network := "tcp"
		if kind == transport.KindQUIC {
			// UDP has no handshake: this finds a missing route (network is unreachable), not a dropping firewall.
			network = "udp"
		}
		if !add(runStage(ctx, StageSocket, kind, host, func(ctx context.Context) error {
			c, err := n.dial(ctx, network, addr)
			if err == nil {
				_ = c.Close()
			}
			return err
		})) {
			return skipRest(dmsg.T("dr_earlier_failed"))
		}
	}
	if tlsConf == nil {
		return skipRest(dmsg.T("dr_no_device"))
	}

	// The WebSocket's own TLS handshake (http/1.1, the same certificate and roots) separates TLS from the upgrade.
	// Through a proxy both happen inside the proxied dial and are reported together. The tunnel's outer TLS carries
	// no client certificate and is for the tunnel host; its issuer shows whether something re-signs it.
	if isWS && !proxied {
		conf := tlsConf.Clone()
		conf.ServerName, conf.NextProtos = e.Relay.Host, []string{transport.WebSocketALPN}
		if kind == transport.KindWSTunnel {
			conf = &tls.Config{RootCAs: tlsConf.RootCAs, ServerName: host, NextProtos: []string{transport.WebSocketALPN}, MinVersion: tls.VersionTLS12}
		}
		var state *tls.ConnectionState
		s := runStage(ctx, StageTLS, kind, host, func(ctx context.Context) error {
			var err error
			state, err = n.tlsDial(ctx, addr, conf)
			return err
		})
		if s.Code == CodeOK {
			s.Detail = issuerOf(state)
			if state != nil && len(state.PeerCertificates) != 0 {
				s.IssuerCN = state.PeerCertificates[0].Issuer.CommonName
			}
		}
		if !add(s) {
			return skipRest(dmsg.T("dr_earlier_failed"))
		}
	}

	// The real dial, forced to this one transport: the same code the race runs, no other fallback.
	start := time.Now()
	sess, err := e.Dialer.Dial(ctx, e.Relay, transport.DialOptions{TLSConfig: tlsConf, Force: kind})
	elapsed := time.Since(start).Milliseconds()
	dialStage := StageTLS
	if isWS {
		dialStage = StageWSUpgrade
	}
	if err != nil {
		if m := wsStatus.FindStringSubmatch(err.Error()); isWS && m != nil {
			info.HTTPStatus, _ = strconv.Atoi(m[1])
		}
		stage, code := classify(err)
		if kind == transport.KindWSTunnel && strings.Contains(err.Error(), "inner tls") {
			// The relay's TLS inside the tunnel: after the upgrade, so it belongs to that stage.
			stage, code = StageWSUpgrade, "inner_"+code
		}
		switch {
		case strings.HasPrefix(code, "inner_"):
			if proxied {
				add(DoctorStage{Stage: StageTLS, Code: CodeOK, Hint: dmsg.T("dr_ws_together")})
			}
		case proxied && stage == StageTLS:
		case proxied:
			// Through a proxy TLS and the upgrade are one step; it got past TLS when the failure is later.
			add(DoctorStage{Stage: StageTLS, Code: CodeSkipped, Hint: dmsg.T("dr_ws_together")})
			stage = StageWSUpgrade
		default:
			stage = dialStage
		}
		add(DoctorStage{Stage: stage, Code: code, ElapsedMS: elapsed, Hint: hintFor(code, kind, host, wsProxy), Detail: redact(err)})
		return skipRest(dmsg.T("dr_earlier_failed"))
	}
	defer func() { _ = sess.Close() }()
	if isWS {
		info.HTTPStatus = http.StatusSwitchingProtocols
	}
	if proxied {
		add(DoctorStage{Stage: StageTLS, Code: CodeOK, Hint: dmsg.T("dr_ws_together")})
	}
	add(DoctorStage{Stage: dialStage, Code: CodeOK, ElapsedMS: elapsed})

	s := runStage(ctx, StageRelayHello, kind, host, func(ctx context.Context) error { return n.hello(ctx, sess) })
	add(s)
	return stages
}

// runStage times fn under stageTimeout and turns its error into a stage.
func runStage(ctx context.Context, stage string, kind transport.Kind, host string, fn func(context.Context) error) DoctorStage {
	ctx, cancel := context.WithTimeout(ctx, stageTimeout)
	defer cancel()
	start := time.Now()
	err := fn(ctx)
	return doctorStage(stage, kind, host, "", time.Since(start), err)
}

func doctorStage(stage string, kind transport.Kind, host, proxy string, elapsed time.Duration, err error) DoctorStage {
	s := DoctorStage{Stage: stage, Code: CodeOK, ElapsedMS: elapsed.Milliseconds()}
	if err != nil {
		_, s.Code = classify(err)
		if stage == StageDNS && !strings.HasPrefix(s.Code, "dns_") && s.Code != "timeout" {
			s.Code = "dns_failed"
		}
		if stage == StageRelayHello && s.Code == "failed" {
			s.Code = "relay_hello_failed"
			if strings.Contains(err.Error(), "goodbye") {
				s.Code = "relay_goodbye"
			}
		}
		if stage == StageDNS && s.Code == "timeout" {
			s.Code = "dns_timeout"
		}
		if stage == StageInnerTLS {
			s.Code = "inner_" + s.Code
		}
		s.Hint, s.Detail = hintFor(s.Code, kind, host, proxy), redact(err)
	}
	return s
}

// transportAddr is the host:port one transport dials.
func transportAddr(t transport.Target, kind transport.Kind) string {
	switch kind {
	case transport.KindQUIC:
		return t.QUICAddr
	case transport.KindTCP:
		return t.TCPAddr
	}
	raw := t.WSURL
	if kind == transport.KindWSTunnel {
		raw = t.TunnelURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// wsStatus finds the HTTP status a WebSocket dial got instead of 101.
var wsStatus = regexp.MustCompile(`status code 101 but got (\d{3})`)

// classify maps a dial error to the stage it belongs to ("" when it only says how the current stage ended) and a
// stable code.
func classify(err error) (string, string) {
	if errors.Is(err, transport.ErrNoAddress) {
		return "", "no_address"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		switch {
		case dnsErr.IsNotFound:
			return StageDNS, "dns_not_found"
		case dnsErr.IsTimeout:
			return StageDNS, "dns_timeout"
		}
		return StageDNS, "dns_failed"
	}
	text := err.Error()
	if m := wsStatus.FindStringSubmatch(text); m != nil {
		return StageWSUpgrade, "http_" + m[1]
	}
	if strings.Contains(text, "proxyconnect") {
		return StageSocket, "proxy_failed"
	}
	var certErr *tls.CertificateVerificationError
	var unknownCA x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &certErr) || errors.As(err, &unknownCA) || errors.As(err, &hostErr) || errors.As(err, &invalid) {
		return StageTLS, "tls_untrusted"
	}
	if errors.Is(err, transport.ErrALPN) {
		return StageTLS, "alpn_mismatch"
	}
	if strings.Contains(text, "certificate required") || strings.Contains(text, "bad certificate") || strings.Contains(text, "unknown certificate") {
		return StageTLS, "client_cert_rejected"
	}
	var alert tls.AlertError
	var qerr *quic.TransportError
	if errors.As(err, &alert) || (errors.As(err, &qerr) && qerr.ErrorCode.IsCryptoError()) {
		return StageTLS, "tls_alert"
	}
	var idle *quic.IdleTimeoutError
	var hsTimeout *quic.HandshakeTimeoutError
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &idle) || errors.As(err, &hsTimeout) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "", "timeout"
	}
	switch {
	case errors.Is(err, syscall.ENETUNREACH):
		return StageSocket, "network_unreachable"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return StageSocket, "host_unreachable"
	case errors.Is(err, syscall.ECONNREFUSED):
		return StageSocket, "connection_refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "", "connection_reset"
	}
	return "", "failed"
}

// hintFor is the next step for a failure code.
func hintFor(code string, kind transport.Kind, host, proxy string) string {
	proto := map[transport.Kind]string{transport.KindQUIC: "UDP 443", transport.KindTCP: "TCP 443", transport.KindWS: "TCP 443", transport.KindWSTunnel: "TCP 443"}[kind]
	switch {
	case strings.HasPrefix(code, "inner_"):
		return dmsg.T("dr_inner_tls")
	case code == "tls_untrusted" && kind == transport.KindWSTunnel:
		return dmsg.T("dr_tunnel_untrusted", host)
	case code == "dns_not_found":
		return dmsg.T("dr_dns_not_found", host)
	case code == "dns_failed" || code == "dns_timeout":
		return dmsg.T("dr_dns_failed", host)
	case code == "network_unreachable" || code == "host_unreachable":
		return dmsg.T("dr_network_unreachable", proto)
	case code == "connection_refused":
		return dmsg.T("dr_connection_refused", proto)
	case code == "connection_reset":
		return dmsg.T("dr_connection_reset", proto)
	case code == "timeout":
		return dmsg.T("dr_timeout", proto)
	case code == "proxy_failed":
		return dmsg.T("dr_proxy_failed", proxy)
	case strings.HasPrefix(code, "http_"):
		return dmsg.T("dr_ws_status", strings.TrimPrefix(code, "http_"))
	case code == "tls_untrusted":
		return dmsg.T("dr_tls_untrusted", host)
	case code == "tls_alert":
		return dmsg.T("dr_tls_alert")
	case code == "client_cert_rejected":
		return dmsg.T("dr_client_cert")
	case code == "alpn_mismatch":
		return dmsg.T("dr_alpn")
	case code == "relay_goodbye" || code == "relay_hello_failed":
		return dmsg.T("dr_relay_hello")
	case code == "no_address":
		return dmsg.T("dr_no_address")
	}
	return dmsg.T("dr_failed")
}

// issuerOf names the certificate issuer the TLS stage saw: a TLS-inspecting proxy shows up as an unexpected one.
func issuerOf(st *tls.ConnectionState) string {
	if st == nil || len(st.PeerCertificates) == 0 {
		return ""
	}
	iss := st.PeerCertificates[0].Issuer
	name := strings.TrimSpace(strings.Join(iss.Organization, " ") + " " + iss.CommonName)
	if name == "" {
		return ""
	}
	return "issuer: " + name
}

// userinfo matches credentials in a URL inside an error text.
var userinfo = regexp.MustCompile(`//[^/@\s]+@`)

// redact returns the error text without URL credentials.
func redact(err error) string {
	if err == nil {
		return ""
	}
	return userinfo.ReplaceAllString(err.Error(), "//")
}

// targetStages tests the named machine: the tunnel over the normal transport race (or hsulabd, or this
// computer's own sshd, as ssh would go), then sshd's first line. The preflight runs read-only.
func targetStages(ctx context.Context, e Env, n doctorNet, machine string, dev Device, tlsConf *tls.Config, rep *DoctorReport) []DoctorStage {
	tunnel := DoctorStage{Stage: StageTargetTunnel, Code: CodeSkipped}
	login := DoctorStage{Stage: StageSSHLogin, Code: CodeSkipped}
	if machine == "" {
		tunnel.Hint, login.Hint = dmsg.T("dr_no_machine"), dmsg.T("dr_no_machine")
		return []DoctorStage{tunnel, login}
	}
	host := machine + HostSuffix
	if e.Remote == nil {
		tunnel.Hint, login.Hint = dmsg.T("dr_failed"), dmsg.T("dr_earlier_failed")
		return []DoctorStage{tunnel, login}
	}
	loginName := ""
	if e.LoginFor != nil {
		loginName = e.LoginFor(host)
	}
	pf := e.preflight(ctx, false)
	pfRep, m := pf.Run(ctx, host, loginName)
	rep.Route = pfRep.Route
	for _, c := range pfRep.Checks {
		if (c.Name == "machine" || c.Name == "access") && c.State != StateOK {
			tunnel.Code, tunnel.Hint = c.Code, c.Message
			login.Hint = dmsg.T("dr_earlier_failed")
			return []DoctorStage{tunnel, login}
		}
	}

	// Every tunnel is bound to the account it logs in as (PROTOCOL.md 12.28): the login ssh would use, else the
	// person's default login (the preflight picked it).
	account := pfRep.Login
	var conn io.ReadWriteCloser
	start := time.Now()
	switch pfRep.Route {
	case RouteLocal:
		tunnel.Transport, tunnel.Hint = viaLocal, dmsg.T("dr_local_route")
		dial := e.DialLocalSSHD
		if dial == nil {
			dial = dialLocalSSHD
		}
		c, err := dial(ctx)
		if err != nil {
			tunnel.Code, tunnel.Detail = "sshd_not_running", redact(err)
			tunnel.Hint = sshdOffMessage(e.local(ctx).GOOS, "")
		} else {
			tunnel.Code, conn = CodeOK, c
		}
	case RouteDaemon:
		tunnel.Transport = viaDaemon
		c, br, err := localapi.DialSSHProxy(ctx, e.Endpoint, machine, account)
		if err != nil {
			var p *localapi.Problem
			tunnel.Code, tunnel.Hint, tunnel.Detail = "daemon_unavailable", msg.T("daemon_unavailable"), redact(err)
			if errors.As(err, &p) {
				ce := daemonRefusal(p, machine)
				tunnel.Code, tunnel.Hint = p.Code, ce.Error()
			}
		} else {
			tunnel.Code, tunnel.Hint, conn = CodeOK, dmsg.T("dr_daemon_route"), readCloser{Reader: br, Closer: c}
		}
	default:
		tunnel.Code, tunnel.Hint, tunnel.Transport, conn = directTunnel(ctx, e, n, m, account, dev, tlsConf, &tunnel)
	}
	tunnel.ElapsedMS = time.Since(start).Milliseconds()
	if conn == nil {
		login.Hint = dmsg.T("dr_earlier_failed")
		return []DoctorStage{tunnel, login}
	}
	defer func() { _ = conn.Close() }()

	login.Transport = tunnel.Transport
	start = time.Now()
	banner, err := readBanner(conn, n.banner)
	login.ElapsedMS = time.Since(start).Milliseconds()
	switch {
	case err != nil && banner == "":
		login.Code = "sshd_no_answer"
		login.Hint = msg.T("pf_sshd_no_answer", m.Name) + ". " + sshdOffMessage(strings.ToLower(m.OS), m.Name)
		login.Detail = redact(err)
	case !strings.HasPrefix(banner, "SSH-"):
		login.Code, login.Hint = "not_ssh", dmsg.T("dr_not_ssh")
	default:
		login.Code, login.Hint, login.Detail = CodeOK, dmsg.T("dr_sshd_answered", banner, host), "sshd: "+banner
		// The read-only preflight knows what would stop the login itself: certificate, account, host keys.
		for _, c := range pfRep.Checks {
			if c.State == StateFail {
				login.Code, login.Hint = c.Code, c.Message
				break
			}
		}
	}
	return []DoctorStage{tunnel, login}
}

// directTunnel opens the tunnel the way `hsulab connect ssh proxy` does without hsulabd: the transport race, the relay's
// Hello, then the SSH stream to the machine.
func directTunnel(ctx context.Context, e Env, n doctorNet, m Machine, account string, dev Device, tlsConf *tls.Config, s *DoctorStage) (string, string, string, io.ReadWriteCloser) {
	if tlsConf == nil || dev == nil {
		return "device_not_ready", msg.T("pf_device_not_ready"), "", nil
	}
	if m.GrantID == "" {
		return "grant_unknown", msg.T("no_access", m.Name), "", nil
	}
	userID, links, err := e.Remote.Chain(ctx, dev.KeyID())
	if err != nil {
		s.Detail = redact(err)
		return "device_not_ready", msg.T("pf_device_not_ready"), "", nil
	}
	sess, err := e.Dialer.Dial(ctx, e.Relay, transport.DialOptions{TLSConfig: tlsConf})
	if err != nil {
		s.Detail = redact(err)
		return "relay_unreachable", dmsg.T("dr_relay_unreachable"), "", nil
	}
	kind := string(sess.Kind())
	if err := n.hello(ctx, sess); err != nil {
		_ = sess.Close()
		s.Detail = redact(err)
		return "relay_unreachable", msg.T("relay_refused"), kind, nil
	}
	self := forward.Self{UserID: userID, DeviceKeyID: dev.KeyID(), Noise: dev.Noise(), Proof: links}
	octx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := n.openSSH(octx, sess, self, m, account)
	if err != nil {
		_ = sess.Close()
		s.Detail = redact(err)
		if _, code := classify(err); code == "timeout" {
			return "tunnel_timeout", dmsg.T("dr_tunnel_timeout", m.Name), kind, nil
		}
		return "tunnel_refused", msg.T("tunnel_refused", m.Name), kind, nil
	}
	return CodeOK, "", kind, sessionConn{ReadWriteCloser: conn, sess: sess}
}

// sessionConn closes the relay session with the stream.
type sessionConn struct {
	io.ReadWriteCloser
	sess transport.Session
}

func (c sessionConn) Close() error {
	err := c.ReadWriteCloser.Close()
	_ = c.sess.Close()
	return err
}

// readCloser pairs the buffered reader of the hsulabd connection with the connection.
type readCloser struct {
	io.Reader
	io.Closer
}

func (r readCloser) Write([]byte) (int, error) { return 0, errors.New("read only") }

// readBanner reads sshd's identification line, waiting at most wait. It writes nothing, so no login starts.
func readBanner(conn io.ReadWriteCloser, wait time.Duration) (string, error) {
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := bufio.NewReader(io.LimitReader(conn, 512)).ReadString('\n')
		done <- result{strings.TrimSpace(line), err}
	}()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case r := <-done:
		if r.line != "" {
			return r.line, nil
		}
		if r.err == nil {
			r.err = io.EOF
		}
		return "", r.err
	case <-t.C:
		_ = conn.Close()
		return "", errors.New("no answer within " + strconv.Itoa(int(wait.Seconds())) + "s")
	}
}
