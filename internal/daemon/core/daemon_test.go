package core

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/commands"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/metrics"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// pipeStream adds CloseWrite to a net.Pipe end, which is enough for the control stream.
type pipeStream struct{ net.Conn }

func (p pipeStream) CloseWrite() error { return nil }

// fakeSession is one relay session: stream 0 is a pipe whose other end the test drives.
type fakeSession struct {
	daemonEnd net.Conn
	done      chan struct{}
	once      sync.Once
}

func (s *fakeSession) Kind() transport.Kind { return transport.KindTCP }
func (s *fakeSession) OpenStream(context.Context) (transport.Stream, error) {
	return pipeStream{s.daemonEnd}, nil
}

func (s *fakeSession) AcceptStream(context.Context) (transport.Stream, error) {
	return nil, io.EOF
}
func (s *fakeSession) Done() <-chan struct{}      { return s.done }
func (s *fakeSession) PeerKeyID() string          { return "" }
func (s *fakeSession) RemoteAddr() netip.AddrPort { return netip.AddrPort{} }
func (s *fakeSession) Close() error {
	s.once.Do(func() { close(s.done) })
	return s.daemonEnd.Close()
}

type fakeDialer struct {
	sessions chan *fakeSession
}

func (d *fakeDialer) Dial(_ context.Context, _ transport.Target, opts transport.DialOptions) (transport.Session, error) {
	if opts.TLSConfig == nil || opts.TLSConfig.Certificates == nil {
		return nil, io.ErrUnexpectedEOF
	}
	_ = tls.VersionTLS13
	daemonEnd, relayEnd := net.Pipe()
	s := &fakeSession{daemonEnd: daemonEnd, done: make(chan struct{})}
	d.sessions <- s
	relayConns <- relayEnd
	return s, nil
}

// relayConns hands the relay end of each session to the test.
var relayConns = make(chan net.Conn, 4)

func TestControlLoopHelloAckCommandPing(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy.json"), "", "", nil, policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := OpenSettings(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := settings.Update(func(s *Settings) { s.MachineID = "11111111-2222-4333-8444-555555555555" }); err != nil {
		t.Fatal(err)
	}
	restarts := make(chan struct{}, 4)
	disp := &commands.Dispatcher{Restart: func() { restarts <- struct{}{} }}
	dialer := &fakeDialer{sessions: make(chan *fakeSession, 4)}
	d := New(Deps{
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Identity:     id,
		Settings:     settings,
		Version:      "test",
		Dialer:       dialer,
		Policy:       store,
		Commands:     disp,
		Sampler:      metrics.NewSampler(),
		Now:          time.Now,
		Backoff:      func(int) time.Duration { return 10 * time.Millisecond },
		PingInterval: time.Hour,
		Reports:      signerFor(t, id),
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	relay := <-relayConns
	send := func(env *controlv1.Envelope) {
		t.Helper()
		if err := WriteFrame(relay, env); err != nil {
			t.Fatal(err)
		}
	}
	recv := func() *controlv1.Envelope {
		t.Helper()
		_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
		env, err := ReadFrame(relay)
		if err != nil {
			t.Fatalf("read frame: %v", err)
		}
		return env
	}

	// Plain control frames skip the signed reports (daemon_hello, metrics, command results) the daemon sends too.
	plain := func() *controlv1.Envelope {
		t.Helper()
		for {
			if env := recv(); env.GetMachineReport() == nil {
				return env
			}
		}
	}
	hello := plain()
	h := hello.GetHello()
	if h == nil || h.MachineId != "11111111-2222-4333-8444-555555555555" || h.Kind != controlv1.ClientKind_CLIENT_KIND_DAEMON {
		t.Fatalf("hello = %+v", hello)
	}
	send(&controlv1.Envelope{Body: &controlv1.Envelope_Welcome{Welcome: &controlv1.Welcome{ProtoVersion: 1, RelayTime: timestamppb.Now()}}})

	// Revocations are applied and acknowledged with the highest sequence.
	send(&controlv1.Envelope{Body: &controlv1.Envelope_Revocations{Revocations: &controlv1.Revocations{Seq: 7, Items: []*controlv1.Revocation{
		{Seq: 7, Kind: "user_disabled", SubjectId: "u1"},
	}}}})
	ack := plain()
	if ack.GetAck() == nil || ack.GetAck().Seq != 7 {
		t.Fatalf("ack = %+v", ack)
	}

	// A RESTART command runs and reports its result.
	send(&controlv1.Envelope{Body: &controlv1.Envelope_Command{Command: &controlv1.Command{Id: "cmd-1", Kind: controlv1.CommandKind_COMMAND_KIND_RESTART}}})
	var res controlv1.CommandResult
	for {
		env := recv()
		if env.GetMachineReport() == nil {
			continue
		}
		rep, raw := verifyReport(t, id, env)
		if rep.Kind != "command_result" {
			continue
		}
		if err := proto.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
		break
	}
	if !res.Ok || res.Id != "cmd-1" {
		t.Fatalf("command result = %+v", &res)
	}
	select {
	case <-restarts:
	case <-time.After(5 * time.Second):
		t.Fatal("restart was not requested")
	}

	// Ping gets a pong.
	send(&controlv1.Envelope{Body: &controlv1.Envelope_Ping{Ping: &controlv1.Ping{Nonce: 42}}})
	pong := plain()
	for pong.GetPong() == nil && pong.GetMetrics() != nil {
		pong = plain()
	}
	if pong.GetPong() == nil || pong.GetPong().Nonce != 42 {
		t.Fatalf("pong = %+v", pong)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run returned %v", err)
	}
	_ = relay.Close()
}

// A relay that says Goodbye with a retry hint is retried after that hint, with jitter and without escalating the
// reconnect backoff; the next Welcome brings the daemon up.
func TestRelayGoodbyeRetryHintHonoured(t *testing.T) {
	id, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	store, err := policystore.Open(filepath.Join(dir, "policy.json"), "", "", nil, policy.Verifier{RPID: "portal.hsulab.net", Origins: []string{"https://portal.hsulab.net"}})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := OpenSettings(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := settings.Update(func(s *Settings) { s.MachineID = "11111111-2222-4333-8444-555555555555" }); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var sleeps []time.Duration
	backoffCalls := 0
	dialer := &fakeDialer{sessions: make(chan *fakeSession, 4)}
	d := New(Deps{
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Identity: id, Settings: settings, Version: "test", Dialer: dialer, Policy: store,
		Commands: &commands.Dispatcher{Restart: func() {}}, Sampler: metrics.NewSampler(), Now: time.Now,
		Backoff: func(int) time.Duration {
			mu.Lock()
			defer mu.Unlock()
			backoffCalls++
			return time.Hour
		},
		Sleep: func(ctx context.Context, delay time.Duration) bool {
			mu.Lock()
			sleeps = append(sleeps, delay)
			mu.Unlock()
			return ctx.Err() == nil
		},
		PingInterval: time.Hour,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()

	// First session: the relay is not ready and says so with a 40 ms hint, then closes the carrier.
	relay := <-relayConns
	_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
	if env, err := ReadFrame(relay); err != nil || env.GetHello() == nil {
		t.Fatalf("hello = %v, %v", env, err)
	}
	if err := WriteFrame(relay, &controlv1.Envelope{Body: &controlv1.Envelope_Goodbye{Goodbye: &controlv1.Goodbye{Reason: "not_ready", RetryAfterMs: 40}}}); err != nil {
		t.Fatal(err)
	}
	_ = relay.Close()

	// Second session: the relay is back and welcomes the daemon.
	relay = <-relayConns
	_ = relay.SetReadDeadline(time.Now().Add(5 * time.Second))
	if env, err := ReadFrame(relay); err != nil || env.GetHello() == nil {
		t.Fatalf("second hello = %v, %v", env, err)
	}
	if err := WriteFrame(relay, &controlv1.Envelope{Body: &controlv1.Envelope_Welcome{Welcome: &controlv1.Welcome{ProtoVersion: 1, RelayTime: timestamppb.Now()}}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !d.Status().Connected {
		if time.Now().After(deadline) {
			t.Fatal("daemon did not reconnect after the relay came back")
		}
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run returned %v", err)
	}
	_ = relay.Close()

	mu.Lock()
	defer mu.Unlock()
	if backoffCalls != 0 {
		t.Fatalf("escalating backoff used %d times for a relay retry", backoffCalls)
	}
	if len(sleeps) == 0 || sleeps[0] < 40*time.Millisecond || sleeps[0] > 60*time.Millisecond {
		t.Fatalf("retry delay = %v, want the 40 ms hint plus at most half of it", sleeps)
	}
}

// The retry delay honors the hint as a minimum, caps long hints, and uses the minimum backoff without one.
func TestRelayRetryDelayBounds(t *testing.T) {
	for i := 0; i < 50; i++ {
		if d := (&relayRetry{retryAfter: 200 * time.Millisecond}).delay(); d < 200*time.Millisecond || d > 300*time.Millisecond {
			t.Fatalf("hint 200ms -> %v", d)
		}
		if d := (&relayRetry{retryAfter: time.Hour}).delay(); d < maxRelayHint || d > maxRelayHint+maxRelayHint/2 {
			t.Fatalf("long hint -> %v", d)
		}
		if d := (&relayRetry{}).delay(); d < transport.ReconnectBackoffMin || d > transport.ReconnectBackoffMin+transport.ReconnectBackoffMin/2 {
			t.Fatalf("no hint -> %v", d)
		}
	}
}
