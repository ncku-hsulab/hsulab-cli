// Package core runs hsulabd's control loop: it keeps one authenticated session to the relay,
// sends Hello, inventory and metrics, and applies the policy, revocations, commands and metrics
// mode the relay sends back (protocol sections 8.3 to 8.6). Data streams (forwards, SSH, public
// routes) are S6 and S7 and are not handled here.
package core

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/commands"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/metrics"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
)

// ProtoVersion is the hsulab-connect protocol version sent in Hello.
const ProtoVersion = 1

// ErrRelayRejected means the relay closed the session after the QUIC/TCP handshake, before
// Welcome: an authentication failure (transport S3 reports it as Done). Retried with backoff.
var ErrRelayRejected = errors.New("relay_rejected")

// ErrMTLSIntercepted means a TLS-intercepting proxy broke the client certificate exchange.
// Networks like this are unsupported in v1 (PROTOCOL §12.1).
var ErrMTLSIntercepted = errors.New("mtls_intercepted")

// ErrClockSkew means the local clock differs from the relay's by more than the tolerance. The
// daemon fails closed: it stays disconnected and applies nothing.
var ErrClockSkew = errors.New("clock_skew")

// relayRetry is a relay Goodbye that asks the daemon to come back: "not_ready" (the relay is starting) or
// "shutdown" (it is restarting), or any Goodbye with a retry hint. The daemon honors the hint without
// escalating its reconnect backoff, so a restarted relay is reached promptly.
type relayRetry struct {
	reason     string
	retryAfter time.Duration
}

// maxRelayHint caps a relay's retry hint. A relay turning a large fleet away spreads it over up to 31 s (1 s plus a
// random share of up to 30 s, PROTOCOL.md 12.27); a longer hint is cut to that.
const maxRelayHint = 31 * time.Second

func (r *relayRetry) Error() string { return "relay not ready: goodbye " + r.reason }

// delay is the wait before the next attempt: at least the relay's hint (or the minimum backoff when the hint
// is zero), with up to half again as much jitter so daemons do not reconnect in lockstep.
func (r *relayRetry) delay() time.Duration {
	base := r.retryAfter
	if base <= 0 {
		base = transport.ReconnectBackoffMin
	}
	if base > maxRelayHint {
		base = maxRelayHint
	}
	return base + time.Duration(rand.Int64N(int64(base/2)+1)) //nolint:gosec // jitter, not security
}

// retryableGoodbye reports whether a Goodbye asks for a reconnect rather than refusing the daemon.
func retryableGoodbye(g *controlv1.Goodbye) bool {
	return g.GetRetryAfterMs() > 0 || g.GetReason() == "not_ready" || g.GetReason() == "shutdown"
}

// Deps are the daemon's collaborators. Tests replace Dialer and the sampler.
type Deps struct {
	Mesh interface {
		StartSession(context.Context, transport.Session) func()
		HandleControl(*controlv1.Envelope) error
		SetTrafficWatch(bool)
		MeshTraffic() []*controlv1.MeshTraffic
	}
	Log      *slog.Logger
	Identity *keys.Identity
	Settings *SettingsStore
	Version  string
	Dialer   transport.Dialer
	Policy   *policystore.Store
	Commands *commands.Dispatcher
	Sampler  *metrics.Sampler
	// Inventory returns the hardware description (inventory.Cache.Get: collected at most hourly).
	// It is sent at the start of each session and again when its hash changed at a re-check.
	Inventory func(ctx context.Context) (inventory.Inventory, error)
	// InventoryRecheck is how often a session asks Inventory again; zero uses inventory.MaxAge.
	InventoryRecheck time.Duration
	Now              func() time.Time
	// Backoff returns the delay before reconnect attempt n (0-based). Nil uses the design's
	// backoff: 1 s doubling to 32 s, with jitter.
	Backoff func(attempt int) time.Duration
	// Sleep waits d or returns false when ctx ends. Nil uses a timer.
	Sleep func(ctx context.Context, d time.Duration) bool
	// PingInterval overrides transport.AppPingInterval in tests.
	PingInterval time.Duration
	// Streams serves data streams (forwards) for each session. Nil disables them. Hook: forward.
	Streams Streams
	// HostKeys reports the SSH host keys, signed by the machine key (Hook: sshd). It runs after Welcome
	// and every minute of the session; a report is sent when the keys differ from the last one sent. A nil
	// function or an error sends nothing.
	HostKeys func(ctx context.Context) (*controlv1.HostKeys, error)
	// SshdStatus reports whether sshd listens, whether host keys exist, and which would-be-mapped accounts
	// exist (Hook: sshd, PROTOCOL.md 12.5). It runs with HostKeys; a report is sent when it changes. Nil
	// sends nothing.
	SshdStatus func() *controlv1.SshdStatus
	// Directory holds Portal's verified snapshot for role and admin decisions, and PortalKeys the
	// trusted Portal keys (PROTOCOL 12.1, "Role grants and the admin pseudo-grant"). Nil
	// disables the proof exchange; role grants then fail closed.
	Directory  *directory.Cache
	PortalKeys *directory.KeySet
	// FetchPortalKeys reads Portal's P2 key set from the Portal origin over HTTPS (PROTOCOL.md 12.1c, H2). It is the
	// only source of Portal keys: the relay's copy is ignored. Nil means no key can be fetched, so proofs signed by
	// keys not yet trusted wait.
	FetchPortalKeys func(ctx context.Context) (directory.PortalKeys, error)
	// KeysRetry is the shortest time between two Portal key fetches (zero uses portalKeysRetry).
	KeysRetry time.Duration
	// Accounts is the shared-server side (account removal, confirmed creation, ledger report). Nil
	// disables it: the daemon then answers those messages with shared_server_unsupported.
	Accounts AccountOps
}

// Status is the live connection state, for `hsulab daemon status`.
type Status struct {
	Connected bool
	Transport string
	Problem   string
}

// Daemon runs the control loop.
type Daemon struct {
	deps   Deps
	mu     sync.Mutex
	status Status
	// pendingProof is a directory proof that waits for the Portal key set that verifies it (under mu).
	pendingProof *directory.Proof
	// policyMu lets one policy version at a time be accepted: the session's read loop and directoryWatch both do it.
	policyMu sync.Mutex
	// waitingPolicies are the versions kept until the next Portal key set, in order (under policyMu, mustWait).
	waitingPolicies []*controlv1.Policy
	// keysFetchedAt is when the Portal keys were last fetched from the origin (under mu); keysWanted asks
	// directoryWatch to fetch them again.
	keysFetchedAt time.Time
	keysWanted    chan struct{}
	// catchingUp is true from Welcome until the relay's catch-up ends (ReplayComplete); caughtReductions collects
	// the reductions it replays meanwhile. Only the session's read loop uses them.
	catchingUp       bool
	caughtReductions []policystore.Reduction
	// sessionSend sends on the current relay session's control stream; nil while disconnected.
	sessionSend func(*controlv1.Envelope)
}

// errNotConnected means the daemon has no relay session to ask.
var errNotConnected = &localapi.Problem{Code: "relay_not_connected", Message: "hsulabd is not connected to HsuLab Connect"}

// RequestAccessView asks the relay for the owner's current AccessView (AccessViewRequest, PROTOCOL
// 12.1). It fails with relay_not_connected when no session is up.
func (d *Daemon) RequestAccessView() error {
	d.mu.Lock()
	send := d.sessionSend
	d.mu.Unlock()
	if send == nil {
		return errNotConnected
	}
	send(&controlv1.Envelope{Body: &controlv1.Envelope_AccessViewRequest{AccessViewRequest: &controlv1.AccessViewRequest{}}})
	return nil
}

func (d *Daemon) setSessionSend(send func(*controlv1.Envelope)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sessionSend = send
}

// New returns a daemon for deps.
func New(deps Deps) *Daemon {
	if deps.Log == nil {
		deps.Log = slog.Default()
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Backoff == nil {
		deps.Backoff = defaultBackoff
	}
	if deps.Sleep == nil {
		deps.Sleep = sleepCtx
	}
	if deps.PingInterval == 0 {
		deps.PingInterval = transport.AppPingInterval
	}
	if deps.InventoryRecheck == 0 {
		deps.InventoryRecheck = inventory.MaxAge
	}
	if deps.KeysRetry == 0 {
		deps.KeysRetry = portalKeysRetry
	}
	return &Daemon{deps: deps, keysWanted: make(chan struct{}, 1)}
}

// newPathID names one relay session in Hello (PROTOCOL.md 12.34): a random 128-bit value drawn for every connection.
// After a network change the relay can still hold the previous carrier for a while. A new pathId makes it replace that
// carrier at once and send the full catch-up, where a repeated one would make this session a spare without control.
func (d *Daemon) newPathID() []byte {
	id := make([]byte, 16)
	if _, err := crand.Read(id); err != nil {
		d.deps.Log.Warn("no path id: the relay cannot tell this session from the previous one", "error", err)
		return nil
	}
	return id
}

// ActiveSessions counts open data streams (forwards). The updater installs only when it is zero,
// so an update never cuts a session in use. It is 0 when no stream hook is configured.
func (d *Daemon) ActiveSessions() int {
	if d.deps.Streams == nil {
		return 0
	}
	return d.deps.Streams.ActiveStreams()
}

func (d *Daemon) recheckStreams() {
	if d.deps.Streams != nil {
		d.deps.Streams.Recheck()
	}
}

// Status returns the current connection state.
func (d *Daemon) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.status
}

func (d *Daemon) setStatus(f func(*Status)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(&d.status)
}

// Run connects and serves until ctx ends, reconnecting with backoff after every failure.
func (d *Daemon) Run(ctx context.Context) error {
	attempt := 0
	for {
		if ctx.Err() != nil {
			return nil //nolint:nilerr // the context ended; a clean stop is the result
		}
		if d.deps.Settings.Get().MachineID == "" {
			// Not enrolled yet: wait for `hsulab connect machine add` to pin the genesis policy.
			if !d.deps.Sleep(ctx, 5*time.Second) {
				return nil
			}
			continue
		}
		started := d.deps.Now()
		err := d.connectOnce(ctx)
		d.setStatus(func(s *Status) { s.Connected, s.Transport = false, "" })
		if ctx.Err() != nil {
			return nil //nolint:nilerr // the context ended; a clean stop is the result
		}
		var retry *relayRetry
		if err != nil {
			problem := errString(err)
			if errors.Is(err, ErrClockSkew) || errors.Is(err, ErrRelayRejected) || errors.Is(err, ErrMTLSIntercepted) {
				problem = err.Error()
			}
			if errors.As(err, &retry) {
				problem = retry.Error()
			}
			d.setStatus(func(s *Status) { s.Problem = problem })
		}
		if d.deps.Now().Sub(started) >= transport.ReconnectResetAfter {
			attempt = 0
		}
		var delay time.Duration
		if retry != nil {
			// The relay asked for a short retry: its hint, not the escalating backoff.
			delay = retry.delay()
		} else {
			delay = d.deps.Backoff(attempt)
			attempt++
		}
		d.deps.Log.Info("relay session ended", "error", errString(err), "retryIn", delay.String())
		if !d.deps.Sleep(ctx, delay) {
			return nil
		}
	}
}

func (d *Daemon) connectOnce(ctx context.Context) error {
	tlsConfig, err := keys.TLSConfig(d.deps.Identity, d.deps.Now())
	if err != nil {
		return err
	}
	r := d.deps.Settings.Get().Relay
	target := transport.Target{Host: r.Host, QUICAddr: r.QUICAddr, TCPAddr: r.TCPAddr, WSURL: r.WSURL, TunnelURL: r.TunnelURL}
	sess, err := d.deps.Dialer.Dial(ctx, target, transport.DialOptions{TLSConfig: tlsConfig})
	if err != nil {
		var verify *tls.CertificateVerificationError
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &verify) || errors.As(err, &unknown) {
			return ErrMTLSIntercepted
		}
		return err
	}
	if p, ok := sess.(*transport.Path); ok {
		go d.logUpgrades(ctx, p.Upgrades())
	}
	defer func() { _ = sess.Close() }()
	return d.serve(ctx, sess)
}

// serve runs one session: Hello, then the read loop, with metrics and pings in the background.
func (d *Daemon) serve(ctx context.Context, sess transport.Session) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ctrl, err := sess.OpenStream(ctx)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = sess.Close()
	}()

	out := make(chan *controlv1.Envelope, 64)
	writeErr := make(chan error, 1)
	go func() {
		if err := writeControl(ctx, ctrl, out); err != nil {
			writeErr <- err
			cancel()
		}
	}()
	send := func(env *controlv1.Envelope) {
		select {
		case out <- env:
		case <-ctx.Done():
		}
	}

	policyVersion, head := d.deps.Policy.Version()
	hello := &controlv1.Hello{
		ProtoVersion:    ProtoVersion,
		Kind:            controlv1.ClientKind_CLIENT_KIND_DAEMON,
		MachineId:       d.deps.Settings.Get().MachineID,
		DaemonVersion:   d.deps.Version,
		Os:              hostOS(),
		Addrs:           inventory.Addresses(),
		Transport:       TransportEnum(sess.Kind()),
		Caps:            []string{"metrics", "update", "remove", "policy-result"},
		RevocationsSeen: d.deps.Policy.RevocationSeq(),
		PolicyVersion:   policyVersion,
		PolicyHeadHash:  head,
		PathId:          d.newPathID(),
	}
	if d.deps.Mesh != nil {
		hello.Caps = append(hello.Caps, "mesh")
	}
	send(&controlv1.Envelope{Body: &controlv1.Envelope_Hello{Hello: hello}})

	welcome, err := readWelcome(ctx, ctrl)
	if err != nil {
		// The relay may close the carrier right after its Goodbye: the retry answer wins over that close.
		var retry *relayRetry
		if errors.As(err, &retry) {
			return retry
		}
		select {
		case <-sess.Done():
			// The carrier ended before Welcome: the relay rejected the client after the handshake.
			return ErrRelayRejected
		default:
		}
		return err
	}
	if err := policy.CheckClockSkew(d.deps.Now(), welcome.RelayTime.AsTime()); err != nil {
		return ErrClockSkew
	}
	// The relay's catch-up follows Welcome; it ends with ReplayComplete. Only the read loop below touches these.
	d.catchingUp, d.caughtReductions = true, nil
	d.setStatus(func(s *Status) { s.Connected, s.Transport, s.Problem = true, string(sess.Kind()), "" })
	d.setSessionSend(send)
	defer d.setSessionSend(nil)
	// The daemon says what it runs and which policy it applies: a Hello after Welcome is the daemon_hello report.
	d.sendReport(send, hello)
	d.deps.Log.Info("connected to relay", "transport", sess.Kind())
	if d.deps.Mesh != nil {
		stopMesh := d.deps.Mesh.StartSession(ctx, sess)
		defer stopMesh()
	}
	// Hook: data streams (forward). They end with the session, through ctx.
	if d.deps.Streams != nil {
		go d.deps.Streams.Serve(ctx, sess)
	}

	if d.deps.Inventory != nil {
		go d.reportInventory(ctx, send)
	}
	// The account ledger is replayed on every session: each report replaces the server's list.
	if d.deps.Accounts != nil {
		go d.reportLocalAccounts(ctx, send)
	}
	// Hook: host keys (sshd). The document is signed by the machine key, so the relay cannot forge it.
	go d.hostKeysWatch(ctx, send)
	go d.sshdStatusWatch(ctx, send)
	go d.deps.Sampler.Run(ctx, func(s metrics.Sample) {
		d.sendMetrics(out, metricsMessage(s))
	})
	lastPong := make(chan struct{}, 1)
	go d.pings(ctx, send, lastPong, cancel)
	go d.directoryWatch(ctx, send)

	for {
		env, err := ReadFrame(ctrl)
		if err != nil {
			select {
			case werr := <-writeErr:
				return werr
			default:
			}
			return err
		}
		done, err := d.handle(ctx, env, send, lastPong)
		if err != nil || done {
			return err
		}
	}
}

// reportInventory sends the inventory now, then re-checks it every InventoryRecheck and sends it
// again only when its hash changed. Inventory is cached, so a reconnect does not re-collect.
func (d *Daemon) reportInventory(ctx context.Context, send func(*controlv1.Envelope)) {
	sent := ""
	check := func() {
		inv, err := d.deps.Inventory(ctx)
		if err != nil || inv.Hash == sent {
			return
		}
		sent = inv.Hash
		d.sendReport(send, inventoryMessage(inv))
	}
	check()
	ticker := time.NewTicker(d.deps.InventoryRecheck)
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

// logUpgrades records when a re-probe moved the session to a faster carrier. Control-stream
// migration (Hello with resume, PROTOCOL §12.1) waits for the proto fields from S4. The path
// closes the channel when the session ends; ctx is the daemon's, so that is where this stops
// (a closed channel read in a loop spun a core and flooded the journal, 2026-12-06).
func (d *Daemon) logUpgrades(ctx context.Context, upgrades <-chan transport.Kind) {
	for {
		select {
		case <-ctx.Done():
			return
		case k, ok := <-upgrades:
			if !ok {
				return
			}
			d.deps.Log.Info("relay path upgraded", "transport", k)
		}
	}
}

// pings sends an application ping every interval; a session with no pong for two intervals ends.
func (d *Daemon) pings(ctx context.Context, send func(*controlv1.Envelope), pong chan struct{}, cancel context.CancelFunc) {
	ticker := time.NewTicker(d.deps.PingInterval)
	defer ticker.Stop()
	var nonce uint64
	waiting := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-pong:
			waiting = false
		case <-ticker.C:
			if waiting {
				d.deps.Log.Info("relay missed a pong; closing session")
				cancel()
				return
			}
			nonce++
			waiting = true
			send(&controlv1.Envelope{Body: &controlv1.Envelope_Ping{Ping: &controlv1.Ping{Nonce: nonce}}})
		}
	}
}

// applyRevocations applies one relay revocation batch and returns the sequence the policy store reached. A device-key
// revocation counts only with a signed hsulab.key-revocation/1 document that the directory verifies (H-3). An item
// without a document, or with one that does not parse, is ignored; the relay's position fields are never used. The other
// kinds go to the policy store by sequence. The directory resolves the documents before the sequence advances, so a
// failure leaves the sequence unacknowledged and the relay resends the batch.
func (d *Daemon) applyRevocations(batch *controlv1.Revocations) (uint64, error) {
	items := make([]policystore.Revocation, 0, len(batch.Items))
	var signed []policy.Envelope
	devices := 0
	for _, it := range batch.Items {
		items = append(items, policystore.Revocation{Seq: it.Seq, Kind: it.Kind, GrantID: it.GrantId, SubjectID: it.SubjectId})
		if it.Kind != "device_key" {
			continue
		}
		devices++
		if len(it.KeyRevocation) == 0 {
			// Normal: the relay reports the end of every browser key this way. It revokes nothing here.
			d.deps.Log.Debug("revocation without a document", "keyId", it.SubjectId)
			continue
		}
		var env policy.Envelope
		if err := json.Unmarshal(it.KeyRevocation, &env); err != nil {
			d.noteUnsignedRevocation(it)
			continue
		}
		signed = append(signed, env)
	}
	if devices > 0 {
		if err := d.resolveRevocations(signed); err != nil {
			return 0, err
		}
	}
	return d.deps.Policy.ApplyRevocations(items)
}

// noteUnsignedRevocation logs a relay device-key item whose document does not parse, once per position.
func (d *Daemon) noteUnsignedRevocation(it *controlv1.Revocation) {
	if d.deps.Directory != nil {
		d.deps.Directory.NoteUnsigned("relay", it.SubjectId, it.RevokedAtChainSeq, it.RevokedAtHeadHash)
	}
}

// resolveRevocations verifies the device-key revocation documents (the held snapshot's and the given relay documents)
// with the directory and records those that count in the policy store's revocation table. The pinned chains are the
// policy's current and previous signers.
func (d *Daemon) resolveRevocations(signed []policy.Envelope) error {
	if d.deps.Directory == nil {
		return errors.New("device-key revocations need the directory")
	}
	docs := d.deps.Directory.VerifyRevocations(signed, d.deps.Policy.PinnedSigners(), d.deps.Policy.RevokedKeys())
	return d.deps.Policy.ApplyDeviceKeyRevocations(docs)
}

// acceptPolicy verifies a policy version and tells Connect where the policy stands (PolicyResult, PROTOCOL.md 6): the
// dashboard's 已生效 waits for it. After a refusal the last good policy stays in force. Only the code is logged, never
// free text. The session's read loop and directoryWatch both call it, so it must not touch catchingUp or
// caughtReductions.
func (d *Daemon) acceptPolicy(p *controlv1.Policy, send func(*controlv1.Envelope)) {
	d.policyMu.Lock()
	defer d.policyMu.Unlock()
	d.acceptPolicyLocked(p, send)
}

// retryWaitingPolicies checks the waiting versions again, in order. One that must still wait is kept again.
func (d *Daemon) retryWaitingPolicies(send func(*controlv1.Envelope)) {
	d.policyMu.Lock()
	defer d.policyMu.Unlock()
	waiting := d.waitingPolicies
	d.waitingPolicies = nil
	for _, p := range waiting {
		d.acceptPolicyLocked(p, send)
	}
}

func (d *Daemon) acceptPolicyLocked(p *controlv1.Policy, send func(*controlv1.Envelope)) {
	// A new session delivers the versions after the accepted one again.
	d.waitingPolicies = slices.DeleteFunc(d.waitingPolicies, func(w *controlv1.Policy) bool {
		return bytes.Equal(w.GetEnvelope(), p.GetEnvelope())
	})
	_, err := d.deps.Policy.Accept(p.GetEnvelope(), d.deps.Now())
	version, _ := d.deps.Policy.Version()
	if err != nil {
		code := policy.CodeOf(err)
		d.deps.Log.Warn("policy rejected", "code", code)
		if d.mustWait(code) {
			d.waitingPolicies = append(d.waitingPolicies, p)
		}
		d.sendReport(send, &controlv1.PolicyResult{Version: version, Ok: false, ErrorCode: code})
		return
	}
	// Connect cleared the reductions before this version (PROTOCOL.md 12.20 S1, 12.26). ReplaceReductions drops those
	// still waiting for ReplayComplete.
	if err := d.deps.Policy.ClearReductionsBefore(p.GetFeedSeq()); err != nil {
		d.deps.Log.Warn("reductions not cleared", "error", err.Error())
	}
	d.deps.Log.Info("policy accepted", "version", version)
	d.recheckStreams() // Hook: open streams are checked against the new policy.
	d.sendReport(send, &controlv1.PolicyResult{Version: version, Ok: true})
}

// maxWaitingPolicies bounds what a relay can make the daemon keep.
const maxWaitingPolicies = 64

// mustWait reports whether a version refused with code is kept until the next Portal key set. Its chain may hold a link
// by a member key this daemon does not have yet, or it follows a version that waits for that reason. The relay sends each
// version once in a session (PROTOCOL.md 12.35 rule 8), so a dropped one would stay unapplied until the next session.
func (d *Daemon) mustWait(code string) bool {
	if len(d.waitingPolicies) >= maxWaitingPolicies {
		return false
	}
	return code == policy.CodeSignerNotInPreviousSet || (code == policy.CodePolicyVersionGap && len(d.waitingPolicies) > 0)
}

// handle applies one relay message. It returns done when the session must end.
func (d *Daemon) handle(ctx context.Context, env *controlv1.Envelope, send func(*controlv1.Envelope), pong chan struct{}) (bool, error) {
	switch b := env.Body.(type) {
	case *controlv1.Envelope_Welcome:
		// Welcome is only valid once per session; ignore repeats.
	case *controlv1.Envelope_Policy:
		d.acceptPolicy(b.Policy, send)
	case *controlv1.Envelope_Revocations:
		seq, err := d.applyRevocations(b.Revocations)
		if err != nil {
			return false, err
		}
		d.recheckStreams() // Hook: a revoked grant closes its open splices at once.
		send(&controlv1.Envelope{Body: &controlv1.Envelope_Ack{Ack: &controlv1.Ack{Seq: seq}}})
	case *controlv1.Envelope_Command:
		cmd := commands.Command{ID: b.Command.Id, Kind: commandKind(b.Command.Kind), Version: b.Command.Version}
		go func() {
			res := d.deps.Commands.Handle(ctx, cmd)
			d.sendReport(send, &controlv1.CommandResult{
				Id: res.ID, Ok: res.OK, ErrorCode: res.ErrorCode,
			})
		}()
	case *controlv1.Envelope_MetricsMode:
		if !d.deps.Sampler.SetInterval(millis(b.MetricsMode.IntervalMs)) {
			d.deps.Log.Warn("metrics interval refused", "ms", b.MetricsMode.IntervalMs)
		} else if d.deps.Mesh != nil {
			d.deps.Mesh.SetTrafficWatch(b.MetricsMode.MeshWatch && millis(b.MetricsMode.IntervalMs) == metrics.WatchInterval)
		}
	case *controlv1.Envelope_AccessView:
		// What this owner can reach. The forward manager verifies every entry before it mounts it.
		if d.deps.Streams != nil {
			if err := d.deps.Streams.ApplyAccessView(ctx, b.AccessView); err != nil {
				// The view is stored; a failed mount is reported in hsulab connect status (per-mount problem).
				d.deps.Log.Warn("access view applied with mount problems", "version", b.AccessView.GetVersion(), "error", err)
			}
		}
	case *controlv1.Envelope_Reduction:
		// Owner reductions (PROTOCOL 12.1 U1-U4) join the overlay the policy store enforces, so a
		// reduced SSH or Portal-certificate login closes at once. The relay replays the ones in force after every
		// Welcome; that set replaces the overlay when the replay ends (ReplayComplete).
		r := policystore.Reduction{
			Seq: b.Reduction.GetSeq(), Kind: b.Reduction.GetKind(), Target: b.Reduction.GetTarget(),
			ServerTime: b.Reduction.GetServerTime().AsTime(),
		}
		if d.catchingUp {
			d.caughtReductions = append(d.caughtReductions, r)
			break
		}
		if _, err := d.deps.Policy.ApplyReductions([]policystore.Reduction{r}); err != nil {
			d.deps.Log.Warn("reduction refused", "kind", b.Reduction.GetKind())
		} else {
			d.recheckStreams() // Hook: open streams are checked against the new overlay.
		}
	case *controlv1.Envelope_AccountRemoval:
		go d.removeAccounts(ctx, send, b.AccountRemoval.GetDocument())
	case *controlv1.Envelope_AccountCreateConfirm:
		c := b.AccountCreateConfirm
		req := AccountConfirm{
			ConfirmationID: c.GetConfirmationId(), UserID: c.GetUserId(), GrantID: c.GetGrantId(),
			Account: c.GetAccount(), ExpiresAt: c.GetExpiresAt().AsTime(),
		}
		go d.confirmAccount(ctx, send, req)
	case *controlv1.Envelope_ReplayComplete:
		// The end of the relay's catch-up (PROTOCOL.md 12.25): the overlay becomes exactly the reductions it replayed, so
		// a reduction Connect cleared meanwhile is lifted (12.20). Live reductions that arrived during the replay are
		// in that set too; a repeated one is ignored by its seq.
		if d.catchingUp {
			d.catchingUp = false
			if err := d.deps.Policy.ReplaceReductions(d.caughtReductions); err != nil {
				d.deps.Log.Warn("reductions refused", "error", err.Error())
			}
			d.caughtReductions = nil
			d.recheckStreams()
		}
	case *controlv1.Envelope_MachineSettings:
		// The owner's autoUpdate choice from Connect (PATCH /machines/{id}/settings). The updater reads
		// the same store on every check, so the change applies at the next check and persists.
		auto := b.MachineSettings.GetAutoUpdate()
		if err := d.deps.Settings.Update(func(s *Settings) { s.AutoUpdate = auto }); err != nil {
			d.deps.Log.Warn("machine settings not saved", "error", err.Error())
		}
	case *controlv1.Envelope_PortalKeys:
		// The relay's copy of the Portal key set is never trusted (PROTOCOL.md 12.1c, H2). The keys come from the
		// Portal origin (refreshPortalKeys), so the message is ignored.
	case *controlv1.Envelope_DirectoryProof:
		d.acceptDirectoryProof(directory.Proof{
			Body: string(b.DirectoryProof.GetBody()), Signature: policy.EncodeBase64URL(b.DirectoryProof.GetSignature()), KID: b.DirectoryProof.GetKid(),
		})
	case *controlv1.Envelope_RouteAttach:
		if d.deps.Streams != nil {
			d.deps.Streams.AttachRoute(b.RouteAttach.GetRouteId(), b.RouteAttach.GetService(), int(b.RouteAttach.GetPort()))
		}
	case *controlv1.Envelope_RouteDetach:
		if d.deps.Streams != nil {
			d.deps.Streams.DetachRoute(b.RouteDetach.GetRouteId())
		}
	case *controlv1.Envelope_Ping:
		send(&controlv1.Envelope{Body: &controlv1.Envelope_Pong{Pong: &controlv1.Pong{Nonce: b.Ping.Nonce}}})
	case *controlv1.Envelope_Pong:
		select {
		case pong <- struct{}{}:
		default:
		}
	case *controlv1.Envelope_Goodbye:
		d.deps.Log.Info("relay said goodbye", "reason", b.Goodbye.Reason)
		return true, nil
	default:
		if d.deps.Mesh != nil && !d.catchingUp {
			if err := d.deps.Mesh.HandleControl(env); err != nil {
				d.deps.Log.Warn("mesh directory refused", "error", err.Error())
			}
		}
	}
	return false, nil
}

func readWelcome(ctx context.Context, ctrl transport.Stream) (*controlv1.Welcome, error) {
	_ = ctrl.SetDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = ctrl.SetDeadline(time.Time{}) }()
	env, err := ReadFrame(ctrl)
	if err != nil {
		return nil, err
	}
	w := env.GetWelcome()
	if w == nil {
		// A relay that is still starting (or shutting down) says Goodbye instead of Welcome. Name the
		// reason, so the retry loop waits for readiness rather than reporting a broken relay.
		if g := env.GetGoodbye(); g != nil {
			if retryableGoodbye(g) {
				return nil, &relayRetry{reason: g.GetReason(), retryAfter: time.Duration(g.GetRetryAfterMs()) * time.Millisecond}
			}
			return nil, fmt.Errorf("relay said goodbye: %s", g.GetReason())
		}
		return nil, errors.New("relay did not answer Hello with Welcome")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return w, nil
}

func defaultBackoff(attempt int) time.Duration {
	d := transport.ReconnectBackoffMin
	for i := 0; i < attempt && d < transport.ReconnectBackoffMax; i++ {
		d *= 2
	}
	if d > transport.ReconnectBackoffMax {
		d = transport.ReconnectBackoffMax
	}
	// Jitter between 50% and 100% of the step keeps restarts from synchronizing.
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1)) //nolint:gosec // jitter, not security
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func millis(ms uint32) time.Duration { return time.Duration(ms) * time.Millisecond }

func commandKind(k controlv1.CommandKind) commands.Kind {
	switch k {
	case controlv1.CommandKind_COMMAND_KIND_RESTART:
		return commands.KindRestart
	case controlv1.CommandKind_COMMAND_KIND_UPDATE:
		return commands.KindUpdate
	case controlv1.CommandKind_COMMAND_KIND_REMOVE:
		return commands.KindRemove
	}
	return ""
}

// TransportEnum is the Hello transport for a dialed kind; hsulabd and the CLI's own sessions both report it.
func TransportEnum(k transport.Kind) controlv1.Transport {
	switch k {
	case transport.KindQUIC:
		return controlv1.Transport_TRANSPORT_QUIC
	case transport.KindTCP:
		return controlv1.Transport_TRANSPORT_TCP
	case transport.KindWS:
		return controlv1.Transport_TRANSPORT_WS
	case transport.KindWSTunnel:
		return controlv1.Transport_TRANSPORT_WS_TUNNEL
	}
	return controlv1.Transport_TRANSPORT_UNSPECIFIED
}

func inventoryMessage(inv inventory.Inventory) *controlv1.Inventory {
	msg := &controlv1.Inventory{
		Hash:             inv.Hash,
		CpuModel:         inv.CPUModel,
		CpuCores:         uint32(inv.CPUCores), //nolint:gosec // core counts are small
		MemoryTotalBytes: inv.MemoryTotal,
		CpuVendor:        inv.CPUVendor,
		CpuPhysicalCores: uint32(inv.CPUPhysicalCores), //nolint:gosec // core counts are small
		CpuBaseHz:        inv.CPUBaseHz,
		CpuMaxHz:         inv.CPUMaxHz,
		MemoryType:       inv.MemoryType,
		MemorySpeedMts:   inv.MemorySpeedMTs,
		SystemVendor:     inv.SystemVendor,
		SystemModel:      inv.SystemModel,
	}
	for _, g := range inv.GPUs {
		msg.Gpus = append(msg.Gpus, &controlv1.Gpu{Name: g.Name, MemoryTotalBytes: g.MemoryTotal, Vendor: g.Vendor, DriverVersion: g.DriverVersion})
	}
	for _, d := range inv.Disks {
		msg.Disks = append(msg.Disks, &controlv1.Disk{Mount: d.Mount, TotalBytes: d.TotalBytes})
	}
	for _, d := range inv.Drives {
		msg.Drives = append(msg.Drives, &controlv1.Drive{Model: d.Model, SizeBytes: d.SizeBytes, Kind: d.Kind})
	}
	for _, i := range inv.Interfaces {
		msg.Interfaces = append(msg.Interfaces, &controlv1.NetworkInterface{Name: i.Name, Kind: i.Kind, SpeedMbps: i.SpeedMbps})
	}
	return msg
}

func metricsMessage(s metrics.Sample) *controlv1.Metrics {
	msg := &controlv1.Metrics{
		SampledAt:       timestamppb.New(s.At),
		CpuPercent:      s.CPUPercent,
		MemoryUsedBytes: s.MemoryUsed,
		// Throughput since the previous sample; the relay stores it as networkRx/TxBytesPerSec.
		NetworkRxBytesPerSec: s.NetRxPerSec,
		NetworkTxBytesPerSec: s.NetTxPerSec,
	}
	for _, g := range s.GPUs {
		// Utilization is left unset when the GPU does not report it (a vGPU answers "[N/A]"): the
		// dashboard shows "—" and still shows the memory used.
		u := &controlv1.GpuUsage{MemoryUsedBytes: g.MemoryUsed}
		if g.UtilizationKnown {
			u.UtilizationPercent = &g.Utilization
		}
		// Unknown temperature, power and clock (a vGPU's "[N/A]") stay unset, never 0.
		u.TemperatureCelsius, u.PowerWatts, u.PowerLimitWatts, u.SmClockMhz = g.TemperatureC, g.PowerW, g.PowerLimitW, g.SMClockMHz
		msg.Gpus = append(msg.Gpus, u)
	}
	if s.Load != nil {
		msg.Load1, msg.Load5, msg.Load15 = &s.Load.One, &s.Load.Five, &s.Load.Fifteen
	}
	if s.Swap != nil {
		msg.SwapUsedBytes, msg.SwapTotalBytes = &s.Swap.Used, &s.Swap.Total
	}
	msg.MemoryCacheBytes = s.MemoryCache
	for _, i := range s.Interfaces {
		msg.Interfaces = append(msg.Interfaces, &controlv1.InterfaceUsage{Name: i.Name, RxBytesPerSec: i.RxPerSec, TxBytesPerSec: i.TxPerSec})
	}
	for _, d := range s.Disks {
		msg.Disks = append(msg.Disks, &controlv1.DiskUsage{Mount: d.Mount, UsedBytes: d.UsedBytes})
	}
	return msg
}
