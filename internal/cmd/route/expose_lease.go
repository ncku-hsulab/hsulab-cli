package route

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
		return "the route's lease expired (this computer did not report for about two minutes) and the Portal deleted it"
	case "not_leased":
		return "the route is no longer kept alive by this computer (its lease was removed)"
	case "not_found":
		return "the route no longer exists (deleted on the web, or no longer yours)"
	}
	return "the route was deleted on the web"
}

// asCLIError is how a running exposure reports that its route is gone.
func (e *routeGoneError) asCLIError() *clierr.Error {
	if e.reason == "not_leased" {
		return &clierr.Error{Exit: clierr.ExitConflict, Code: "lease_revoked", Message: e.describe() + "; stopping", Err: e}
	}
	return &clierr.Error{
		Exit: clierr.ExitNotFound, Code: "route_deleted", Message: e.describe() + "; stopping",
		Hint: "run `hsulab expose` again to create a new route", Err: e,
	}
}

// portWatch reports when the upstream starts or stops accepting connections.
type portWatch struct {
	target exposeTarget
	local  bool // the upstream is this machine, so a 127.0.0.1-only listener can be explained
	up     *bool
	say    func(format string, args ...any)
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
		w.say("Service is up on %s.", w.target.address())
	case w.local && netcheck.ListeningLoopbackOnly(ctx, w.target.host, w.target.port):
		w.say("Port %d only listens on 127.0.0.1; bind it to 0.0.0.0 or %s so the gateway can reach it. Waiting…", w.target.port, w.target.host)
	case first:
		w.say("Waiting for %s… (nothing listens yet; the route is ready)", w.target.address())
	default:
		w.say("Service on %s stopped answering; waiting…", w.target.address())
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
		say("warning: could not record the exposure locally: %v", err)
	}
	defer func() { _ = removeRecord(target.routeID) }()

	watch := &portWatch{target: target, local: local, say: say}
	if listening {
		up := true
		watch.up = &up
		say("Forwarding https://%s → %s. Press Ctrl-C to stop and delete the route.", target.hostname, target.address())
	} else {
		say("Route https://%s is ready. Press Ctrl-C to stop and delete the route.", target.hostname)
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
				say("%s.", capitalize(gone.describe()))
				return gone.asCLIError()
			case ctx.Err() != nil:
				return stopTemporary(ctx, svc, target, say)
			case err != nil:
				// Keep trying: the route stays until the lease runs out, so a short outage is harmless.
				if !failing {
					say("warning: could not reach the Portal (%v); retrying. The route is deleted if this lasts about two minutes.", clierr.AsError(err).Error())
				}
				failing = true
			case failing:
				say("Reconnected to the Portal.")
				failing = false
			}
		}
	}
}

// stopTemporary deletes the route after Ctrl-C; the Portal removes it from the gateway at once.
func stopTemporary(ctx context.Context, svc service, target exposeTarget, say func(string, ...any)) error {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
	defer cancel()
	say("Stopping: deleting https://%s…", target.hostname)
	deleted, err := svc.removeRoute(cleanup, target.routeID, false)
	switch {
	case err == nil:
		say("Deleted https://%s; gateway: %s.", target.hostname, gatewayRemoval(deleted))
		return nil
	case api.IsCode(err, "not_found"):
		say("Deleted https://%s.", target.hostname)
		return nil
	}
	e := clierr.AsError(err)
	return &clierr.Error{
		Exit: e.Exit, Code: "route_delete_failed",
		Message: fmt.Sprintf("could not delete https://%s: %s", target.hostname, e.Error()),
		Hint:    "the Portal deletes it about two minutes after the last heartbeat, or run `hsulab route delete " + target.routeID + "`",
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
