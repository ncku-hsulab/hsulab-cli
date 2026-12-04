package route

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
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
	// connectAttachWait bounds waiting for the Portal to learn that the service is public. Connect
	// tells the Portal about accepted policies asynchronously; in production this took about a minute.
	connectAttachWait = 3 * time.Minute
	// connectAttachRetry is the pause between those attempts.
	connectAttachRetry = 2 * time.Second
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

// createConnectRoute creates the route to the machine service. The Portal learns that the service is
// public from Connect a moment after the policy upload, so service_not_public is retried for a while.
func createConnectRoute(ctx context.Context, f *cmdutil.Factory, svc service, input *portal.AppRouteInput, opts *exposeOptions) (*routeChanged, error) {
	deadline := time.Now().Add(connectAttachWait)
	waiting := false
	for {
		created, err := createWithLabel(ctx, svc, input, opts)
		if !api.IsCode(err, "service_not_public") {
			return created, err
		}
		if time.Now().After(deadline) {
			e := clierr.AsError(err)
			e.Hint = msg.T("hint_portal_not_told")
			return nil, e
		}
		if !waiting {
			cmdutil.Status(f.IOStreams, "%s", msg.T("waiting_portal_service"))
			waiting = true
		}
		select {
		case <-ctx.Done():
			return nil, clierr.ErrCanceled
		case <-time.After(connectAttachRetry):
		}
	}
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
