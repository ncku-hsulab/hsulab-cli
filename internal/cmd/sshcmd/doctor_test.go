package sshcmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/forward"
)

// doctorRelay has one host per transport, so each transport's DNS can fail on its own in a test.
var doctorRelay = transport.Target{
	Host: "relay.test", QUICAddr: "q.relay.test:443", TCPAddr: "t.relay.test:443", WSURL: "wss://w.relay.test/v1/ws",
}

// stubSession is a relay session that carries nothing; the doctor's hello and tunnel are stubbed around it.
type stubSession struct {
	kind   transport.Kind
	closed bool
	mu     sync.Mutex
}

func (s *stubSession) Kind() transport.Kind { return s.kind }
func (s *stubSession) OpenStream(context.Context) (transport.Stream, error) {
	return nil, errors.New("stub")
}

func (s *stubSession) AcceptStream(context.Context) (transport.Stream, error) {
	return nil, errors.New("stub")
}
func (s *stubSession) PeerKeyID() string          { return "" }
func (s *stubSession) RemoteAddr() netip.AddrPort { return netip.AddrPort{} }
func (s *stubSession) Done() <-chan struct{}      { return make(chan struct{}) }

func (s *stubSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *stubSession) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// fakeDialer answers each forced transport with its error, or a session; the race (no Force) with race.
type fakeDialer struct {
	mu       sync.Mutex
	errs     map[transport.Kind]error
	race     error
	raceKind transport.Kind
	forced   []transport.Kind
	races    int
	sessions []*stubSession
}

func (d *fakeDialer) Dial(_ context.Context, target transport.Target, opts transport.DialOptions) (transport.Session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if opts.TLSConfig == nil || opts.TLSConfig.InsecureSkipVerify {
		return nil, errors.New("the doctor must dial with the device's verifying TLS configuration")
	}
	if target.Host != doctorRelay.Host || target.WSURL != doctorRelay.WSURL {
		return nil, fmt.Errorf("unexpected target %+v", target)
	}
	kind := opts.Force
	if kind == "" {
		d.races++
		if d.race != nil {
			return nil, d.race
		}
		kind = d.raceKind
	} else {
		d.forced = append(d.forced, kind)
		if err := d.errs[kind]; err != nil {
			return nil, err
		}
	}
	s := &stubSession{kind: kind}
	d.sessions = append(d.sessions, s)
	return s, nil
}

// doctorTestEnv is an environment with a device, the fake relay and a network where everything answers.
func doctorTestEnv(t *testing.T, d *fakeDialer) Env {
	t.Helper()
	e := testEnv(t)
	e.Relay, e.Dialer = doctorRelay, d
	e.Device = func() (Device, error) { return testDevice{}, nil }
	e.doctor = doctorNet{
		lookup: func(context.Context, string) ([]string, error) { return []string{"192.0.2.1"}, nil },
		dial: func(context.Context, string, string) (net.Conn, error) {
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		},
		tlsDial: func(context.Context, string, *tls.Config) (*tls.ConnectionState, error) {
			return &tls.ConnectionState{}, nil
		},
		proxy:  func(*url.URL) (*url.URL, error) { return nil, nil },
		hello:  func(context.Context, transport.Session) error { return nil },
		banner: 200 * time.Millisecond,
	}
	return e
}

// stage finds one stage of the report.
func stage(t *testing.T, rep DoctorReport, kind, name string) DoctorStage {
	t.Helper()
	for _, s := range rep.Stages {
		if s.Transport == kind && s.Stage == name {
			return s
		}
	}
	t.Fatalf("no stage %s/%s in %+v", kind, name, rep.Stages)
	return DoctorStage{}
}

// The cloud case: DNS over UDP/53 is unreachable, so QUIC and TCP stop at DNS, and the WebSocket goes through the
// environment's HTTPS proxy and works. Each transport keeps its own result.
func TestDoctorQUICAndTCPFailButWebSocketWorks(t *testing.T) {
	d := &fakeDialer{errs: map[transport.Kind]error{
		transport.KindQUIC: errors.New("quic: should not be dialed after DNS failed"),
		transport.KindTCP:  errors.New("tcp: should not be dialed after DNS failed"),
	}}
	e := doctorTestEnv(t, d)
	unreachable := &net.DNSError{Err: "dial udp 10.0.0.2:53: connect: network is unreachable", Name: "relay.test"}
	e.doctor.lookup = func(context.Context, string) ([]string, error) { return nil, unreachable }
	e.doctor.proxy = func(u *url.URL) (*url.URL, error) {
		if u.Scheme != "https" {
			t.Errorf("proxy asked for %s", u)
		}
		return url.Parse("http://user:secret@egress.test:3128")
	}
	rep := Doctor(context.Background(), e, "")

	for _, k := range []string{"quic", "tcp"} {
		if s := stage(t, rep, k, StageDNS); s.Code != "dns_failed" || !strings.Contains(s.Hint, "UDP/53") || !strings.Contains(s.Detail, "network is unreachable") {
			t.Errorf("%s dns = %+v", k, s)
		}
		for _, later := range []string{StageSocket, StageTLS, StageRelayHello} {
			if s := stage(t, rep, k, later); s.Code != CodeSkipped || s.Hint == "" {
				t.Errorf("%s %s = %+v, want skipped with a reason", k, later, s)
			}
		}
	}
	for _, name := range []string{StageTLS, StageWSUpgrade, StageRelayHello} {
		if s := stage(t, rep, "ws", name); s.Code != CodeOK {
			t.Errorf("ws %s = %+v", name, s)
		}
	}
	if s := stage(t, rep, "ws", StageDNS); s.Code != CodeSkipped || !strings.Contains(s.Hint, "egress.test:3128") {
		t.Errorf("ws dns = %+v", s)
	}
	if !slices.Equal(d.forced, []transport.Kind{transport.KindWS}) {
		t.Errorf("forced dials = %v; DNS failures must stop QUIC and TCP before dialing", d.forced)
	}
	if rep.Result != CodeOK || rep.Proxy != "egress.test:3128" {
		t.Fatalf("result %q, proxy %q", rep.Result, rep.Proxy)
	}
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "user:") {
		t.Fatalf("proxy credentials in the report: %s", raw)
	}
	for _, s := range d.sessions {
		if !s.isClosed() {
			t.Fatal("a probe session was left open")
		}
	}
}

// When QUIC and TCP fail after DNS (a timeout and a refused socket), the WebSocket alone still reaches the relay.
func TestDoctorWebSocketAloneReachesTheRelay(t *testing.T) {
	d := &fakeDialer{errs: map[transport.Kind]error{
		transport.KindQUIC: fmt.Errorf("%w: quic: %w", transport.ErrNoTransport, context.DeadlineExceeded),
	}}
	e := doctorTestEnv(t, d)
	e.doctor.dial = func(_ context.Context, network, addr string) (net.Conn, error) {
		if network == "tcp" && strings.HasPrefix(addr, "t.") {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
		}
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}
	rep := Doctor(context.Background(), e, "")
	if s := stage(t, rep, "quic", StageTLS); s.Code != "timeout" || !strings.Contains(s.Hint, "UDP 443") {
		t.Errorf("quic tls = %+v", s)
	}
	if s := stage(t, rep, "tcp", StageSocket); s.Code != "connection_refused" {
		t.Errorf("tcp socket = %+v", s)
	}
	if s := stage(t, rep, "ws", StageRelayHello); s.Code != CodeOK {
		t.Errorf("ws hello = %+v", s)
	}
	if rep.Result != CodeOK {
		t.Fatalf("result = %q", rep.Result)
	}
}

// Every transport fails, each for a different reason: the report tells DNS, an HTTP 503 instead of the upgrade,
// and a timeout apart, and the result is relay_unreachable.
func TestDoctorAllTransportsFailEachForItsOwnReason(t *testing.T) {
	d := &fakeDialer{errs: map[transport.Kind]error{
		transport.KindQUIC: fmt.Errorf("%w: quic: %w", transport.ErrNoTransport, context.DeadlineExceeded),
		transport.KindWS:   fmt.Errorf("%w: ws: failed to WebSocket dial: expected handshake response status code 101 but got 503", transport.ErrNoTransport),
	}}
	e := doctorTestEnv(t, d)
	e.doctor.lookup = func(_ context.Context, host string) ([]string, error) {
		if host == "t.relay.test" {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return []string{"192.0.2.1"}, nil
	}
	rep := Doctor(context.Background(), e, "")
	if s := stage(t, rep, "quic", StageTLS); s.Code != "timeout" {
		t.Errorf("quic = %+v", s)
	}
	if s := stage(t, rep, "tcp", StageDNS); s.Code != "dns_not_found" || !strings.Contains(s.Hint, "t.relay.test") {
		t.Errorf("tcp = %+v", s)
	}
	ws := stage(t, rep, "ws", StageWSUpgrade)
	if ws.Code != "http_503" || !strings.Contains(ws.Hint, "proxy or gateway") {
		t.Errorf("ws = %+v", ws)
	}
	if s := stage(t, rep, "ws", StageTLS); s.Code != CodeOK {
		t.Errorf("ws tls = %+v; the 503 came after TLS", s)
	}
	if rep.Result != "relay_unreachable" || exitFor(rep.Result) == 0 {
		t.Fatalf("result = %q", rep.Result)
	}
	if s := stage(t, rep, "", StageTargetTunnel); s.Code != CodeSkipped {
		t.Fatalf("target = %+v", s)
	}
}

// A refused client certificate or a TLS-inspecting proxy is a TLS failure, not a timeout.
func TestDoctorClassifiesTLSFailures(t *testing.T) {
	for _, tc := range []struct {
		err   error
		stage string
		code  string
	}{
		{&tls.CertificateVerificationError{Err: errors.New("x509: certificate signed by unknown authority")}, StageTLS, "tls_untrusted"},
		{errors.New("remote error: tls: certificate required"), StageTLS, "client_cert_rejected"},
		{transport.ErrALPN, StageTLS, "alpn_mismatch"},
		{errors.New("proxyconnect tcp: dial tcp 10.0.0.1:3128: i/o timeout"), StageSocket, "proxy_failed"},
		{&net.DNSError{Err: "server misbehaving", Name: "x", IsTimeout: true}, StageDNS, "dns_timeout"},
		{&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}, StageSocket, "network_unreachable"},
	} {
		stage, code := classify(tc.err)
		if stage != tc.stage || code != tc.code {
			t.Errorf("classify(%v) = %s %s, want %s %s", tc.err, stage, code, tc.stage, tc.code)
		}
	}
}

// doctorMachine is a reachable machine whose device key has a chain, so the doctor can open the tunnel.
func doctorMachine(t *testing.T, e *Env) *fakeRemote {
	t.Helper()
	m, doc := reachable(t)
	m.NoiseKey = make([]byte, 32)
	m.Login = &SSHLogin{Accounts: []string{"alice"}}
	r := &fakeRemote{machine: m, hostKeys: doc, chained: true}
	e.Remote, e.PortalOrigin = r, portal
	e.Local = func(context.Context) Local { return Local{} }
	return r
}

// The relay works and the tunnel opens, but the machine's sshd never sends its first line.
func TestDoctorRelayWorksButSSHDDoesNotAnswer(t *testing.T) {
	d := &fakeDialer{raceKind: transport.KindTCP}
	e := doctorTestEnv(t, d)
	doctorMachine(t, &e)
	var tunnels int
	e.doctor.openSSH = func(_ context.Context, _ transport.Session, self forward.Self, m Machine, _ string) (io.ReadWriteCloser, error) {
		tunnels++
		if m.ID != machineID || self.DeviceKeyID != testDeviceKey || len(self.Proof) == 0 {
			return nil, fmt.Errorf("tunnel opened with %+v for %s", self, m.ID)
		}
		a, _ := net.Pipe() // sshd never writes
		return a, nil
	}
	rep := Doctor(context.Background(), e, "gpu1")
	tunnel := stage(t, rep, "tcp", StageTargetTunnel)
	login := stage(t, rep, "tcp", StageSSHLogin)
	if tunnel.Code != CodeOK || tunnels != 1 {
		t.Fatalf("tunnel = %+v (%d opened)", tunnel, tunnels)
	}
	if login.Code != "sshd_no_answer" || !strings.Contains(login.Hint, "systemctl") {
		t.Fatalf("login = %+v", login)
	}
	if rep.Result != "sshd_no_answer" || rep.Route != RouteDirect {
		t.Fatalf("result %q route %q", rep.Result, rep.Route)
	}
}

// With an answering sshd the login stage is ok, says that no login was tried, and names sshd's version.
func TestDoctorSSHDAnswersWithoutALogin(t *testing.T) {
	d := &fakeDialer{raceKind: transport.KindWS}
	e := doctorTestEnv(t, d)
	doctorMachine(t, &e)
	wrote := make(chan []byte, 1)
	e.doctor.openSSH = func(context.Context, transport.Session, forward.Self, Machine, string) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		go func() {
			_, _ = b.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			buf := make([]byte, 64)
			n, _ := b.Read(buf) // ends when the doctor closes the tunnel
			wrote <- buf[:n]
		}()
		return a, nil
	}
	rep := Doctor(context.Background(), e, "gpu1")
	login := stage(t, rep, "ws", StageSSHLogin)
	if login.Code != CodeOK || !strings.Contains(login.Hint, "ssh gpu1.ssh.hsulab.internal hostname") || login.Detail != "sshd: SSH-2.0-OpenSSH_9.6" {
		t.Fatalf("login = %+v", login)
	}
	if w := <-wrote; len(w) != 0 {
		t.Fatalf("the doctor wrote %q to sshd", w)
	}
	if rep.Result != CodeOK {
		t.Fatalf("result = %q %s", rep.Result, rep.Hint)
	}
}

// The doctor changes nothing: no certificate, no known_hosts, no SSH config, no key; with SSH not granted it
// does not open a tunnel at all.
func TestDoctorChangesNothing(t *testing.T) {
	d := &fakeDialer{raceKind: transport.KindTCP}
	e := doctorTestEnv(t, d)
	r := doctorMachine(t, &e)
	r.machine.PortalCert = true
	e.doctor.openSSH = func(context.Context, transport.Session, forward.Self, Machine, string) (io.ReadWriteCloser, error) {
		a, b := net.Pipe()
		go func() { _, _ = b.Write([]byte("SSH-2.0-x\r\n")) }()
		return a, nil
	}
	_ = Doctor(context.Background(), e, "gpu1")
	if len(r.signedFor) != 0 {
		t.Fatalf("the doctor asked for certificates: %v", r.signedFor)
	}
	for _, p := range []string{e.ConfigPath(), e.KnownHosts(), e.Keys().CertDir(), filepath.Join(e.Keys().Dir, "id_ed25519")} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the doctor wrote %s", p)
		}
	}

	r.machine.CanSSH, r.machine.Mine = false, false
	races := d.races
	rep := Doctor(context.Background(), e, "gpu1")
	if s := stage(t, rep, "", StageTargetTunnel); s.Code != "ssh_not_granted" {
		t.Fatalf("tunnel without access = %+v", s)
	}
	if d.races != races {
		t.Fatal("a tunnel dial ran without SSH access")
	}
}

// The JSON of a stage has exactly the stable fields (detail only when there is one).
func TestDoctorStageJSONIsStable(t *testing.T) {
	raw, err := json.Marshal(DoctorStage{Stage: StageDNS, Transport: "quic", Code: CodeSkipped})
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]any
	_ = json.Unmarshal(raw, &keys)
	got := make([]string, 0, len(keys))
	for k := range keys {
		got = append(got, k)
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"code", "elapsed_ms", "hint", "stage", "transport"}) {
		t.Fatalf("fields = %v", got)
	}
}

// Without a device key the relay checks stop before TLS and say why; nothing is dialed.
func TestDoctorWithoutDeviceKey(t *testing.T) {
	d := &fakeDialer{}
	e := doctorTestEnv(t, d)
	e.Device = noDevice
	rep := Doctor(context.Background(), e, "")
	if s := stage(t, rep, "tcp", StageTLS); s.Code != CodeSkipped || !strings.Contains(s.Hint, "device key") {
		t.Fatalf("tls = %+v", s)
	}
	if len(d.forced) != 0 || rep.Result != "device_not_ready" {
		t.Fatalf("forced %v, result %q", d.forced, rep.Result)
	}
}

// multiRemote serves several machines and records which ones were touched.
type multiRemote struct {
	mu       sync.Mutex
	machines map[string]Machine
	docs     map[string][]byte
	listed   int
	touched  []string
	signed   []string
}

func (r *multiRemote) touch(what string) {
	r.mu.Lock()
	r.touched = append(r.touched, what)
	r.mu.Unlock()
}

func (r *multiRemote) Resolve(_ context.Context, name string) (Machine, error) {
	r.touch("resolve " + name)
	m, ok := r.machines[name]
	if !ok {
		return Machine{}, &Refusal{Status: 404, Code: "not_found"}
	}
	return m, nil
}

func (r *multiRemote) List(context.Context) ([]MachineRef, error) {
	r.mu.Lock()
	r.listed++
	r.mu.Unlock()
	var out []MachineRef
	for _, m := range r.machines {
		out = append(out, MachineRef{Name: m.Name, CanSSH: m.CanSSH})
	}
	return out, nil
}

func (r *multiRemote) HostKeys(_ context.Context, id string) ([]byte, error) {
	r.touch("hostkeys " + id)
	return r.docs[id], nil
}

func (r *multiRemote) SignCert(ctx context.Context, id, publicKey, device, account string) (Certificate, error) {
	r.touch("sign " + id)
	r.mu.Lock()
	r.signed = append(r.signed, id)
	r.mu.Unlock()
	return (&fakeRemote{}).SignCert(ctx, id, publicKey, device, account)
}

func (r *multiRemote) Chain(context.Context, string) (string, []policy.Envelope, error) {
	return "user", []policy.Envelope{{}}, nil
}

func twoMachines(t *testing.T) *multiRemote {
	t.Helper()
	r := &multiRemote{machines: map[string]Machine{}, docs: map[string][]byte{}}
	for i, name := range []string{"gpu1", "gpu2"} {
		id := fmt.Sprintf("11111111-2222-4333-8444-55555555555%d", i)
		pub, priv := machineKey(t)
		r.machines[name] = Machine{
			ID: id, Name: name, GrantID: "owner", MachineKey: pub, GenesisKeyID: policy.KeyIDFor(pub),
			Online: true, CanSSH: true, SSHEnabled: true, PortalCert: true, Mine: true, OS: "linux",
		}
		r.docs[id] = signedHostKeys(t, id, pub, priv)
	}
	return r
}

// `ssh setup gpu1` and `ssh status gpu1` check gpu1 only: the other machines are not listed, resolved, asked for
// host keys or certificates.
func TestSingleMachineModeTouchesOnlyThatMachine(t *testing.T) {
	r := twoMachines(t)
	e := testEnv(t)
	e.Remote, e.PortalOrigin = r, portal
	e.Device = func() (Device, error) { return testDevice{}, nil }
	e.LoginFor = func(string) string { return "alice" }
	gpu1, gpu2 := r.machines["gpu1"].ID, r.machines["gpu2"].ID

	rep, err := SetupMachine(context.Background(), e, "gpu1")
	if err != nil || len(rep.Machines) != 1 || rep.Machines[0].Machine != "gpu1" || !rep.Machines[0].Ready {
		t.Fatalf("setup gpu1 = %+v, %v", rep, err)
	}
	st, err := StatusMachine(context.Background(), e, "gpu1")
	if err != nil || len(st.Machines) != 1 || st.Machines[0].Machine != "gpu1" {
		t.Fatalf("status gpu1 = %+v, %v", st, err)
	}
	for _, what := range r.touched {
		if strings.Contains(what, "gpu2") || strings.Contains(what, gpu2) {
			t.Fatalf("single-machine mode touched %q (all: %v)", what, r.touched)
		}
	}
	if r.listed != 0 || !slices.Equal(r.signed, []string{gpu1}) {
		t.Fatalf("listed %d times, signed %v", r.listed, r.signed)
	}

	// Without a machine both are checked, as before.
	all, err := Setup(context.Background(), e)
	if err != nil || len(all.Machines) != 2 || r.listed != 1 || !slices.Contains(r.signed, gpu2) {
		t.Fatalf("setup = %+v, %v (listed %d, signed %v)", all, err, r.listed, r.signed)
	}
}

// A machine the person can't reach is explained in single-machine mode; no other machine is tried instead.
func TestSingleMachineModeUnknownMachine(t *testing.T) {
	r := twoMachines(t)
	e := testEnv(t)
	e.Remote = r
	st, err := StatusMachine(context.Background(), e, "nope")
	if err != nil || len(st.Machines) != 1 || st.Machines[0].Ready {
		t.Fatalf("status = %+v, %v", st, err)
	}
	if c, _ := st.Machines[0].FirstFailure(); c.Code != "not_found" {
		t.Fatalf("check = %+v", c)
	}
	if !slices.Equal(r.touched, []string{"resolve nope"}) || r.listed != 0 {
		t.Fatalf("touched %v, listed %d", r.touched, r.listed)
	}
}

func TestMachineArg(t *testing.T) {
	for in, want := range map[string]string{"gpu1": "gpu1", "gpu1.ssh.hsulab.internal": "gpu1"} {
		if got, err := machineArg([]string{in}); err != nil || got != want {
			t.Errorf("machineArg(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"GPU 1", "a.b", "-x"} {
		if _, err := machineArg([]string{bad}); err == nil {
			t.Errorf("machineArg(%q) accepted", bad)
		}
	}
	if got, err := machineArg(nil); err != nil || got != "" {
		t.Errorf("no argument = %q, %v", got, err)
	}
}

// tunnelRelay is doctorRelay with the WebSocket tunnel.
func tunnelRelay() transport.Target {
	r := doctorRelay
	r.TunnelURL = "wss://x.relay.test/v1/tunnel"
	return r
}

// Behind a TLS-inspecting proxy (the Codex cloud's Envoy): DNS fails for QUIC and TCP, the plain WebSocket gets the
// proxy's 503 because the client certificate cannot pass, and the tunnel reaches the relay. The tunnel is its own
// transport in the report.
func TestDoctorTunnelWorksBehindAnInspectingProxy(t *testing.T) {
	d := &fakeDialer{errs: map[transport.Kind]error{
		transport.KindWS: fmt.Errorf("%w: ws: failed to WebSocket dial: expected handshake response status code 101 but got 503", transport.ErrNoTransport),
	}}
	e := doctorTestEnv(t, d)
	e.Relay = tunnelRelay()
	e.doctor.lookup = func(context.Context, string) ([]string, error) {
		return nil, &net.DNSError{Err: "connect: network is unreachable", Name: "relay.test"}
	}
	e.doctor.proxy = func(*url.URL) (*url.URL, error) { return url.Parse("http://127.0.0.1:44349") }
	rep := Doctor(context.Background(), e, "")

	if s := stage(t, rep, "ws", StageWSUpgrade); s.Code != "http_503" {
		t.Errorf("ws = %+v", s)
	}
	for _, name := range []string{StageTLS, StageWSUpgrade, StageRelayHello} {
		if s := stage(t, rep, "ws-tunnel", name); s.Code != CodeOK {
			t.Errorf("ws-tunnel %s = %+v", name, s)
		}
	}
	if s := stage(t, rep, "ws-tunnel", StageDNS); s.Code != CodeSkipped || !strings.Contains(s.Hint, "127.0.0.1:44349") {
		t.Errorf("ws-tunnel dns = %+v", s)
	}
	if rep.Result != CodeOK {
		t.Fatalf("result = %q", rep.Result)
	}
	if !slices.Contains(d.forced, transport.KindWSTunnel) {
		t.Fatalf("forced = %v", d.forced)
	}
}

// A failed pinned check inside the tunnel is its own code after the upgrade, never a reason to trust another root.
func TestDoctorTunnelInnerPinFailure(t *testing.T) {
	d := &fakeDialer{errs: map[transport.Kind]error{
		transport.KindWSTunnel: fmt.Errorf("%w: ws-tunnel: tunnel: inner tls: %w", transport.ErrNoTransport, &tls.CertificateVerificationError{Err: errors.New("x509: certificate signed by unknown authority")}),
	}}
	e := doctorTestEnv(t, d)
	e.Relay = tunnelRelay()
	rep := Doctor(context.Background(), e, "")
	s := stage(t, rep, "ws-tunnel", StageWSUpgrade)
	if s.Code != "inner_tls_untrusted" || !strings.Contains(s.Hint, "posing as the relay") && !strings.Contains(s.Hint, "冒充") {
		t.Fatalf("ws-tunnel upgrade = %+v", s)
	}
	if outer := stage(t, rep, "ws-tunnel", StageTLS); outer.Code != CodeOK {
		t.Fatalf("the outer TLS is not the failing stage: %+v", outer)
	}
}

// Without a tunnel URL the tunnel is listed and skipped, so the report keeps its shape.
func TestDoctorTunnelWithoutURLIsSkipped(t *testing.T) {
	d := &fakeDialer{}
	rep := Doctor(context.Background(), doctorTestEnv(t, d), "")
	if s := stage(t, rep, "ws-tunnel", StageDNS); s.Code != CodeSkipped {
		t.Fatalf("ws-tunnel = %+v", s)
	}
	if slices.Contains(d.forced, transport.KindWSTunnel) {
		t.Fatal("the tunnel was dialed without a URL")
	}
}

type tracedDoctorDialer struct {
	*fakeDialer
	connect func(context.Context, func(string, time.Duration, string, int, error)) error
}

type (
	testObserverKey struct{}
	testObserver    = func(string, time.Duration, string, int, error)
)

func (d *tracedDoctorDialer) WebSocketProbeContext(ctx context.Context, observe testObserver) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithValue(ctx, testObserverKey{}, observe), time.Second)
}

func (d *tracedDoctorDialer) Dial(ctx context.Context, target transport.Target, opts transport.DialOptions) (transport.Session, error) {
	if opts.Force == transport.KindWSTunnel {
		return nil, d.connect(ctx, ctx.Value(testObserverKey{}).(testObserver))
	}
	return d.fakeDialer.Dial(ctx, target, opts)
}

func TestDoctorSeparatesTunnelFailures(t *testing.T) {
	for _, tc := range []struct {
		name       string
		stage      string
		code       string
		httpStatus int
		err        error
	}{
		{"CONNECT refused", StageProxyConnect, "proxy_failed", 0, errors.New("proxyconnect: proxy answered HTTP 503")},
		{"upgrade timed out", StageWSUpgrade, "timeout", 0, context.DeadlineExceeded},
		{"inner TLS untrusted", StageInnerTLS, "inner_tls_untrusted", 101, &tls.CertificateVerificationError{Err: errors.New("untrusted issuer")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := &fakeDialer{}
			e := doctorTestEnv(t, base)
			e.Relay.TunnelURL = "wss://tunnel.example.test/v1/tunnel"
			e.Dialer = &tracedDoctorDialer{fakeDialer: base, connect: func(_ context.Context, observe testObserver) error {
				observe("proxy", 0, "egress.example.test:3128", 0, nil)
				for _, name := range []string{StageProxyConnect, StageTLS, StageWSUpgrade, StageInnerTLS} {
					if name == tc.stage {
						observe(name, 12*time.Millisecond, "", 0, tc.err)
						return tc.err
					}
					switch name {
					case StageTLS:
						observe(name, time.Millisecond, "Example Inspection CA", 0, nil)
					case StageWSUpgrade:
						observe(name, time.Millisecond, "", 101, nil)
					default:
						observe(name, time.Millisecond, "", 0, nil)
					}
				}
				return nil
			}}
			rep := Doctor(context.Background(), e, "")
			got := stage(t, rep, "ws-tunnel", tc.stage)
			if got.Code != tc.code || got.ElapsedMS != 12 {
				t.Fatalf("stage = %+v, want %s after 12 ms", got, tc.code)
			}
			if hello := stage(t, rep, "ws-tunnel", StageRelayHello); hello.Code != CodeSkipped {
				t.Errorf("relay hello = %+v", hello)
			}
			info := rep.Transports[3]
			if info.Proxy != "egress.example.test:3128" || info.HTTPStatus != tc.httpStatus {
				t.Errorf("transport = %+v", info)
			}
			if tc.stage != StageProxyConnect {
				if outer := stage(t, rep, "ws-tunnel", StageTLS); outer.IssuerCN != "Example Inspection CA" {
					t.Errorf("outer TLS = %+v", outer)
				}
			}
		})
	}
}

func TestDoctorReadsRealUpgradeStatusAndIssuer(t *testing.T) {
	client := &transport.Client{}
	tracer, ok := any(client).(webSocketProber)
	if !ok {
		t.Skip("requires the protocol trace API in v0.20.1")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	e := Env{
		Relay:  transport.Target{Host: "example.com", TunnelURL: server.URL + transport.TunnelPath},
		Dialer: client,
	}
	info := DoctorTransport{Transport: transport.KindWSTunnel}
	stages := probeWebSocket(context.Background(), e, doctorNet{}.withDefaults(), tracer, &tls.Config{RootCAs: roots}, &info)
	report := DoctorReport{Stages: stages}
	if s := stage(t, report, "ws-tunnel", StageWSUpgrade); s.Code != "http_503" || info.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("upgrade = %+v, status = %d", s, info.HTTPStatus)
	}
	if s := stage(t, report, "ws-tunnel", StageTLS); s.Code != CodeOK || s.IssuerCN != server.Certificate().Issuer.CommonName {
		t.Fatalf("outer TLS = %+v", s)
	}
	if s := stage(t, report, "ws-tunnel", StageInnerTLS); s.Code != CodeSkipped {
		t.Fatalf("inner TLS = %+v", s)
	}
}
