package route

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-cli/internal/api/portal"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmd/machinecmd"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
)

// How an exposure reaches the service.
const (
	viaDirect  = "direct"
	viaConnect = "connect"
)

// connectService is the machine service an exposure through HsuLab Connect uses.
type connectService = machinecmd.PublicService

// Timings of a Connect exposure. Variables so tests can shorten them.
var (
	// connectLiveWait bounds waiting for the machine to confirm the service. The Portal saves the route at
	// once and serves it when HsuLab Connect reports the machine's signed policy, usually seconds later.
	connectLiveWait = 3 * time.Minute
	// connectLiveRetry is the first pause after a failed status read (the read itself is a long poll); it
	// doubles up to connectLiveRetryMax.
	connectLiveRetry    = 2 * time.Second
	connectLiveRetryMax = 15 * time.Second
	// connectPolicyWait bounds waiting for this computer's hsulabd to run the new policy.
	connectPolicyWait = 30 * time.Second
	// localMachineID finds this computer's enrolled machine; replaced in tests.
	localMachineID = machinecmd.LocalMachineID
	// publishService and unpublishService sign the machine's policy; replaced in tests.
	publishService   = machinecmd.PublishService
	unpublishService = func(ctx context.Context, f *cmdutil.Factory, p connectService, host string) error {
		return p.Unpublish(ctx, f, host)
	}
	waitLocalPolicy = machinecmd.WaitLocalPolicy
)

// chooseVia decides whether the gateway reaches the service directly or through HsuLab Connect, and for
// Connect returns this computer's machine ID. auto takes Connect when this computer is an enrolled
// machine and the upstream is this computer.
func chooseVia(ctx context.Context, f *cmdutil.Factory, opts *exposeOptions, scheme portal.AppRouteUpstreamScheme) (string, string, error) {
	switch strings.ToLower(opts.via) {
	case viaDirect:
		return viaDirect, "", nil
	case viaConnect:
		if opts.host != "" {
			return "", "", clierr.UsageError("%s", msg.T("connect_with_host"))
		}
		if scheme == portal.AppRouteUpstreamSchemeHttps {
			return "", "", clierr.UsageError("%s", msg.T("connect_https"))
		}
		id, ok := localMachineID(ctx)
		if !ok {
			return "", "", &clierr.Error{Exit: clierr.ExitInvalid, Code: "not_enrolled", Message: msg.T("connect_not_enrolled"), Hint: msg.T("hint_connect_not_enrolled")}
		}
		cmdutil.Status(f.IOStreams, "%s", msg.T("note_via_connect"))
		return viaConnect, id, nil
	case "auto", "":
		if opts.host != "" {
			return viaDirect, "", nil
		}
		id, ok := localMachineID(ctx)
		if !ok {
			return viaDirect, "", nil
		}
		if scheme == portal.AppRouteUpstreamSchemeHttps {
			cmdutil.Status(f.IOStreams, "%s", msg.T("note_https_direct"))
			return viaDirect, "", nil
		}
		cmdutil.Status(f.IOStreams, "%s", msg.T("note_via_connect"))
		return viaConnect, id, nil
	}
	return "", "", clierr.UsageError("%s", msg.T("bad_expose_via", opts.via))
}

// publishPort signs the port as a public service of this machine and waits for hsulabd to run it.
func publishPort(ctx context.Context, f *cmdutil.Factory, machineID string, port int) (*connectService, error) {
	p, err := publishService(ctx, f, machineID, port)
	if err != nil {
		e := clierr.AsError(err)
		if e.Hint == "" {
			e.Hint = msg.T("hint_connect_publish_failed")
		}
		return nil, e
	}
	if p.Version > 0 {
		cmdutil.Status(f.IOStreams, "%s", msg.T("connect_signed", p.Service, port, p.MachineName))
		if !waitLocalPolicy(ctx, p.Version, connectPolicyWait) {
			cmdutil.Status(f.IOStreams, "%s", msg.T("connect_policy_slow"))
		}
	}
	return &p, nil
}

// createConnectRoute creates the route to the machine service, once. The Portal saves it before HsuLab
// Connect has told it that the service is public; until then the route is waiting_machine (no traffic) and
// this waits for it to go live, keeping a temporary route's lease alive meanwhile.
func createConnectRoute(ctx context.Context, f *cmdutil.Factory, svc service, input *portal.AppRouteInput, opts *exposeOptions) (*routeChanged, error) {
	created, err := createWithLabel(ctx, svc, input, opts)
	if err != nil || created.Status != portal.AppRouteStatusWaitingMachine {
		return created, err
	}
	cmdutil.Status(f.IOStreams, "%s", msg.T("waiting_machine"))
	temporary := input.Lease == nil || *input.Lease == portal.Temporary
	version, err := awaitMachine(ctx, svc, created.Id.String(), temporary)
	switch {
	case err == nil:
		created.Status, created.StatusReason = portal.AppRouteStatusLive, nil
		created.Receipt = withVersion(created.Receipt, version)
		return created, nil
	case errors.Is(err, errNotConfirmed) && !temporary:
		// A permanent route keeps waiting on the Portal and goes live by itself; the agent keeps it.
		return created, nil
	}
	// Nothing would keep the route: take it back (best effort; a temporary one also expires).
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
	defer cancel()
	_ = svc.remove(cleanup, created.Id.String(), false)
	if errors.Is(err, errNotConfirmed) {
		return nil, &clierr.Error{Exit: clierr.ExitError, Code: "machine_not_confirmed", Message: msg.T("machine_not_confirmed", int(connectLiveWait.Minutes())), Hint: msg.T("hint_portal_not_told")}
	}
	return nil, err
}

// errNotConfirmed: the machine did not confirm the service within connectLiveWait.
var errNotConfirmed = errors.New("the machine did not confirm the service in time")

// awaitMachine waits until the route is served and returns the configuration version that serves it.
// A temporary route gets heartbeats meanwhile; one deleted elsewhere ends the wait with its reason.
func awaitMachine(ctx context.Context, svc service, routeID string, temporary bool) (int, error) {
	waitCtx, cancel := context.WithTimeout(ctx, connectLiveWait)
	defer cancel()
	gone := make(chan error, 1)
	// The heartbeat goroutine ends before awaitMachine returns, and reads the interval up front.
	var beats sync.WaitGroup
	defer beats.Wait()
	if temporary {
		interval := temporaryHeartbeat
		beats.Add(1)
		go func() {
			defer beats.Done()
			beat := time.NewTicker(interval)
			defer beat.Stop()
			for {
				select {
				case <-waitCtx.Done():
					return
				case <-beat.C:
					var g *routeGoneError
					if err := svc.heartbeat(waitCtx, routeID); errors.As(err, &g) {
						gone <- err
						cancel()
						return
					}
				}
			}
		}()
	}
	version, err := waitLive(waitCtx, svc, routeID)
	timedOut := waitCtx.Err() != nil
	cancel()
	beats.Wait()
	select {
	case g := <-gone:
		return 0, g
	default:
	}
	switch {
	case err == nil:
		return version, nil
	case ctx.Err() != nil:
		return 0, clierr.ErrCanceled
	case timedOut:
		return 0, errNotConfirmed
	}
	return 0, err
}

// waitLive follows the gateway status (a long poll) until the newest configuration serves the route.
// While it waits for its machine the route is listed as not served with service_not_public; a route whose
// machine turned out to belong to someone else never goes live.
func waitLive(ctx context.Context, svc service, routeID string) (int, error) {
	cursor, pause := "", connectLiveRetry
	for {
		status, err := svc.sync(ctx, cursor)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-time.After(pause):
			}
			pause = min(pause*2, connectLiveRetryMax)
			continue
		}
		pause = connectLiveRetry
		if status == nil {
			continue // nothing changed while the Portal waited
		}
		cursor = status.Cursor
		code, unserved := notServedCode(status, routeID)
		switch {
		case !unserved && status.ConfigVersion != nil:
			return *status.ConfigVersion, nil
		case code == "machine_owner_required":
			return 0, &clierr.Error{Exit: clierr.ExitError, Code: code, Message: msg.T("machine_owner_mismatch")}
		}
	}
}

// notServedCode is why the newest configuration leaves the route out, if it does.
func notServedCode(status *portal.GatewaySync, routeID string) (string, bool) {
	for _, item := range status.NotServed {
		if item.RouteId.String() == routeID {
			return item.Code, true
		}
	}
	return "", false
}

// withVersion is the receipt with the configuration version that serves the route.
func withVersion(r *portal.RouteChangeReceipt, version int) *portal.RouteChangeReceipt {
	out := portal.RouteChangeReceipt{}
	if r != nil {
		out = *r
	}
	out.ConfigVersion = &version
	return &out
}

// unpublish puts the machine service back after the exposure's route (host) is gone. It reports a failure but
// does not fail the command: the route is already deleted.
func unpublish(ctx context.Context, f *cmdutil.Factory, p *connectService, host string) {
	if p == nil {
		return
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopTimeout)
	defer cancel()
	if err := unpublishService(cleanup, f, *p, host); err != nil {
		cmdutil.Status(f.IOStreams, "%s", msg.T("connect_unpublish_failed", p.Service, p.MachineName, clierr.AsError(err).Error()))
		return
	}
	if p.Created || p.Opened {
		cmdutil.Status(f.IOStreams, "%s", msg.T("connect_unpublished", p.Service, p.MachineName))
	}
}

// machineUUID is the machine ID as the Portal contract types it.
func machineUUID(p *connectService) uuid.UUID {
	id, _ := uuid.Parse(p.MachineID)
	return id
}
