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
	"time"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/mesh"
)

// Trust keeps a verified in-memory directory across carrier reconnects.
// The caller supplies a concurrency-safe snapshot of current revocations.
type Trust struct {
	origin directory.KeySet
	cache  *directory.Cache
}

func NewTrust(revoked func() map[string]policy.RevokedKey) (*Trust, error) {
	if revoked == nil {
		return nil, errors.New("connectedge: missing revocation source")
	}
	t := &Trust{cache: directory.NewCache(time.Now)}
	t.cache.SetMeshSignerTrust(&t.origin, revoked)
	return t, nil
}

// RefreshKeys fetches signing keys directly from the configured Portal origin.
// Never use keys returned by the carrier or bundled in a directory proof.
func (t *Trust) RefreshKeys(ctx context.Context, client *http.Client, origin string) error {
	if client == nil {
		return errors.New("connectedge: missing Portal HTTP client")
	}
	set, err := directory.FetchStreamKeys(ctx, client, origin)
	if err != nil {
		return err
	}
	return t.origin.AcceptOrigin(set)
}

// Update verifies the original signed bytes before advancing the watermark.
func (t *Trust) Update(body, kid string, signature []byte) error {
	snapshot, err := t.origin.Verify(directory.Proof{Body: body, KID: kid, Signature: policy.EncodeBase64URL(signature)})
	if err != nil {
		return err
	}
	return t.cache.Put(snapshot)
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
	if len(identity) != ed25519.PrivateKeySize || trust == nil || trust.cache == nil || !trust.cache.Fresh() {
		return nil, errors.New("connectedge: invalid identity or stale directory")
	}
	private := ed25519.NewKeyFromSeed(identity.Seed())
	if !bytes.Equal(private, identity) {
		return nil, errors.New("connectedge: inconsistent identity")
	}
	key := &keys.MeshKeys{Identity: &keys.Identity{Ed25519Private: private}}
	session, err := mesh.NewEdgeSession(kind, key, carrier, trust.cache, verifier)
	if err != nil {
		return nil, err
	}
	return &client{session, carrier}, nil
}
