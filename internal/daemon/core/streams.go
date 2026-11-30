package core

import (
	"context"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

// Streams is the hook through which data streams run. It is a small, clearly-marked addition to
// the control loop: the forward manager (internal/daemon/forward) implements it, and nothing in
// core depends on forward.
type Streams interface {
	// Serve runs the streams of one relay session until ctx ends. It is called after Welcome.
	Serve(ctx context.Context, sess transport.Session)
	// Recheck closes open target-side streams that the current policy no longer allows.
	Recheck()
	// ActiveStreams counts open target-side data streams.
	ActiveStreams() int
	// ApplyAccessView applies the access view the relay pushed (AccessView, PROTOCOL S6). An error
	// refuses that view only; the previous mounts stay.
	ApplyAccessView(ctx context.Context, view *controlv1.AccessView) error
	// AttachRoute and DetachRoute keep the public routes the relay attaches to this machine (RouteAttach,
	// RouteDetach). An HTTP_ROUTE stream names its route; the service comes from here.
	AttachRoute(routeID, service string, port int)
	DetachRoute(routeID string)
}
