//go:build connect2

// Package connectedge connects one dedicated service to an authenticated
// Connect carrier. It uses a userspace network and never installs host routes.
package connectedge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/mesh"
)

// Trust pins Portal signing keys without fetching any member roster.
// Its zero value is ready for RefreshKeys.
type Trust struct {
	origin directory.KeySet
}

// RefreshKeys fetches signing keys directly from the configured Portal origin.
// Never use keys returned by the carrier or bundled in a directory proof.
func (t *Trust) RefreshKeys(ctx context.Context, client *http.Client, origin string) error {
	if client == nil {
		return errors.New("connectedge: missing Portal HTTP client")
	}
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	set, err := directory.FetchPortalKeys(ctx, &direct, origin)
	if err != nil {
		return err
	}
	return t.origin.AcceptOrigin(set)
}

// Client owns its transport after New succeeds. Run must be active for
// dialing. Losing the control stream withdraws all destinations.
type Client interface {
	Run(context.Context) error
	DialGateway(ctx context.Context, route, machine, service string, port uint16) (net.Conn, error)
	DialTerminal(ctx context.Context, machine, keyID string) (net.Conn, error)
	Close() error
}

type client struct {
	*mesh.EdgeSession
	carrier transport.Session
}

func (c *client) Close() error { return c.carrier.Close() }

// New uses the same dedicated Ed25519 identity used for carrier mTLS.
func New(kind string, identity ed25519.PrivateKey, carrier transport.Session, trust *Trust, verifier policy.Verifier) (Client, error) {
	if len(identity) != ed25519.PrivateKeySize || trust == nil || len(trust.origin.Trusted()) == 0 {
		return nil, errors.New("connectedge: invalid identity or missing Portal keys")
	}
	private := ed25519.NewKeyFromSeed(identity.Seed())
	if !bytes.Equal(private, identity) {
		return nil, errors.New("connectedge: inconsistent identity")
	}
	key := &keys.MeshKeys{Identity: &keys.Identity{Ed25519Private: private}}
	session, err := mesh.NewEdgeSession(kind, key, carrier, &trust.origin, verifier)
	if err != nil {
		return nil, err
	}
	return &client{session, carrier}, nil
}
