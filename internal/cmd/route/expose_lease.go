package route

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/netcheck"
)

// Timings of a running exposure. Variables so tests can run the lifecycle in milliseconds.
var (
	// temporaryHeartbeat keeps a temporary route well inside the Portal's 120 s lease.
	temporaryHeartbeat = 30 * time.Second
	// serviceHeartbeat only updates "last seen"; service routes never expire.
	serviceHeartbeat = 60 * time.Second
	// portCheck is how often the upstream port is tried.
	portCheck = 5 * time.Second
	// stopTimeout bounds deleting the route after Ctrl-C.
	stopTimeout = 15 * time.Second
)

// exposeTarget is what a running exposure keeps alive.
type exposeTarget struct {
	routeID  string
	hostname string
	host     netip.Addr
	port     int
	scheme   string
	// connect is set when the route goes through HsuLab Connect to this machine's hsulabd.
	connect *connectService
}

func (t exposeTarget) local() localService {
	return localService{scheme: t.scheme, host: t.host, port: t.port}
}

func (t exposeTarget) address() string {
	return net.JoinHostPort(t.host.String(), strconv.Itoa(t.port))
}

// deviceName labels the lease in the Portal: this computer's host name.
func deviceName() string {
	name, err := os.Hostname()
	if err != nil || name == "" {
		return "unknown"
	}
	if len(name) > 120 {
		name = name[:120]
	}
	return name
}

// heartbeat extends the route's lease. A gone route comes back as a *routeGoneError.
func (s service) heartbeat(ctx context.Context, id string) error {
	out := &portal.AppRouteLease{}
	err := s.client.Do(ctx, api.Request{Method: http.MethodPost, Path: basePath + "/" + id + "/heartbeat"}, out)
	switch {
	case err == nil:
		return nil
	case api.IsCode(err, "route_deleted"):
		gone := portal.AppRouteGone{Reason: portal.Deleted}
		var e *clierr.Error
		if errors.As(err, &e) {
			if raw, ok := e.Details.(json.RawMessage); ok {
				_ = json.Unmarshal(raw, &gone)
			}
		}
		return &routeGoneError{reason: string(gone.Reason), err: err}
	case api.IsCode(err, "not_found"):
		return &routeGoneError{reason: "not_found", err: err}
	case api.IsCode(err, "not_leased"):
		return &routeGoneError{reason: "not_leased", err: err}
	}
	return err
}

// routeGoneError means the route this computer keeps alive no longer exists for it (or is no
// longer leased): stop, and never create it again.
type routeGoneError struct {
	reason string
	err    error
}

func (e *routeGoneError) Error() string { return e.describe() }
func (e *routeGoneError) Unwrap() error { return e.err }

func (e *routeGoneError) describe() string {
	switch e.reason {
	case "lease_expired":
		return msg.T("gone_lease_expired")
	case "not_leased":
		return msg.T("gone_not_leased")
	case "not_found":
		return msg.T("gone_not_found")
	}
	return msg.T("gone_deleted")
}

// asCLIError is how a running exposure reports that its route is gone.
func (e *routeGoneError) asCLIError() *clierr.Error {
	if e.reason == "not_leased" {
		return &clierr.Error{Exit: clierr.ExitConflict, Code: "lease_revoked", Message: msg.T("stopping", e.describe()), Err: e}
	}
	return &clierr.Error{
		Exit: clierr.ExitNotFound, Code: "route_deleted", Message: msg.T("stopping", e.describe()),
		Hint: msg.T("hint_expose_again"), Err: e,
	}
}

// portWatch reports when the upstream starts or stops accepting connections.
type portWatch struct {
	target exposeTarget
	local  bool // the upstream is this machine, so a 127.0.0.1-only listener can be explained
	up     *bool
	say    func(format string, args ...any)
	// started runs when the service begins to answer.
	started func(ctx context.Context)
}

func (w *portWatch) check(ctx context.Context) {
	up := netcheck.Listening(ctx, w.target.host, w.target.port)
	if w.up != nil && *w.up == up {
		return
	}
	first := w.up == nil
	w.up = &up
	switch {
	case up:
		w.say("%s", msg.T("service_up", w.target.address()))
		if w.started != nil {
			w.started(ctx)
		}
	case w.local && netcheck.ListeningLoopbackOnly(ctx, w.target.host, w.target.port):
		w.say("%s", msg.T("loopback_only_waiting", w.target.port, w.target.host))
	case first:
		w.say("%s", msg.T("waiting_for", w.target.address()))
	default:
		w.say("%s", msg.T("service_stopped", w.target.address()))
	}
}

// runTemporary keeps a temporary route alive in the foreground until Ctrl-C (or SIGTERM),
// then deletes it. A route deleted elsewhere ends the command with route_deleted.
func runTemporary(ctx context.Context, f *cmdutil.Factory, svc service, target exposeTarget, listening, local bool) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	say := func(format string, args ...any) { cmdutil.Status(f.IOStreams, format, args...) }

	record := exposeRecord{
		RouteID: target.routeID, Hostname: target.hostname, URL: "https://" + target.hostname,
		Kind: kindTemporary, Upstream: target.address(), Device: deviceName(), PID: os.Getpid(), CreatedAt: time.Now().UTC(),
	}
	if err := saveRecord(record); err != nil {
		say("%s", msg.T("record_failed", err))
	}
	defer func() { _ = removeRecord(target.routeID) }()

	watch := &portWatch{target: target, local: local, say: say}
	if local {
		watch.started = func(ctx context.Context) {
			_, found := checkHost(ctx, target.local(), target.hostname)
			sayWarnings(say, found)
		}
	}
	if listening {
		up := true
		watch.up = &up
		say("%s", msg.T("forwarding", target.hostname, target.address()))
	} else {
		say("%s", msg.T("route_ready", target.hostname))
		watch.check(ctx)
	}

	beat := time.NewTicker(temporaryHeartbeat)
	defer beat.Stop()
	ports := time.NewTicker(portCheck)
	defer ports.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return stopTemporary(ctx, svc, target, say)
		case <-ports.C:
			watch.check(ctx)
		case <-beat.C:
			err := svc.heartbeat(ctx, target.routeID)
			var gone *routeGoneError
			switch {
			case errors.As(err, &gone):
				say("%s", msg.T("sentence", capitalize(gone.describe())))
				return gone.asCLIError()
			case ctx.Err() != nil:
				return stopTemporary(ctx, svc, target, say)
			case err != nil:
				// Keep trying: the route stays until the lease runs out, so a short outage is harmless.
				if !failing {
					say("%s", msg.T("portal_unreachable_retrying", clierr.AsError(err).Error()))
				}
				failing = true
			case failing:
				say("%s", msg.T("reconnected"))
				failing = false
			}
		}
	}
}

// stopTemporary deletes the route after Ctrl-C; the Portal removes it from the gateway at once.
func stopTemporary(ctx context.Context, svc service, target exposeTarget, say func(string, ...any)) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
	defer cancel()
	say("%s", msg.T("stopping_deleting", target.hostname))
	deleted, err := svc.removeRoute(cleanup, target.routeID, false)
	switch {
	case err == nil:
		say("%s", msg.T("deleted_gateway", target.hostname, gatewayRemoval(deleted)))
		return nil
	case api.IsCode(err, "not_found"):
		say("%s", msg.T("deleted", target.hostname))
		return nil
	}
	e := clierr.AsError(err)
	return &clierr.Error{
		Exit: e.Exit, Code: "route_delete_failed",
		Message: msg.T("delete_failed", target.hostname, e.Error()),
		Hint:    msg.T("hint_delete_failed", target.routeID),
		Err:     err,
	}
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	if s[0] >= 'a' && s[0] <= 'z' {
		return string(s[0]-'a'+'A') + s[1:]
	}
	return s
}
