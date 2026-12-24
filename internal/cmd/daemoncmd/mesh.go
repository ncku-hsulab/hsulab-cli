package daemoncmd

import (
	"context"
	"net"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
	controlv1 "github.com/ncku-hsulab/hsulab-connect-protocol/proto/gen/hsulab/connect/v1"
)

type meshController interface {
	DialContext(context.Context, string, string) (net.Conn, error)
	Handles(controlv1.StreamHeader_Kind) bool
	ServeMesh(context.Context, transport.Stream, *controlv1.StreamHeader, func()) error
	Recheck()
	ActiveStreams() int
	DNSProblem() string
	StartSession(context.Context, transport.Session) func()
	HandleControl(*controlv1.Envelope) error
	SetTrafficWatch(bool)
	MeshTraffic() []*controlv1.MeshTraffic
}
