package localapi

import (
	"context"
	"net"
	"net/http"
)

// Peer is the verified identity of the process at the other end of a connection. It is checked
// when the connection is accepted and carried into every request made on it, so a handler can ask
// who is calling (PeerFrom) instead of trusting that the listener checked it earlier.
type Peer struct {
	// UID is the Unix user ID. It is 0 on Windows.
	UID int
	// SID is the Windows user SID of the token. It is empty on Unix.
	SID string
	// Administrator is true for root on Unix and for a Windows token that is a member of
	// Administrators (an elevated process). A deny-only Administrators membership (an unelevated
	// administrator) is not administrator access.
	Administrator bool
	// Owner is true when the peer is the machine's owner account (the account hsulabd was installed for): its Unix
	// uid is the allowlist's OwnerUID, or its Windows token user is the allowlist's OwnerSID. Root and Administrators
	// are not owners unless they are the owner account itself.
	Owner bool
}

type peerKey struct{}

// WithPeer returns ctx carrying p.
func WithPeer(ctx context.Context, p Peer) context.Context {
	return context.WithValue(ctx, peerKey{}, p)
}

// PeerFrom returns the peer identity carried by ctx; ok is false when there is none.
func PeerFrom(ctx context.Context) (Peer, bool) {
	p, ok := ctx.Value(peerKey{}).(Peer)
	return p, ok
}

// peerCarrier is implemented by the connections a platform listener accepts. Their identity was
// verified in Accept, before any HTTP was read.
type peerCarrier interface {
	peerInfo() Peer
}

// connContext is http.Server.ConnContext: it copies the accepted connection's peer identity into
// the context of every request on that connection. A connection without an identity carries none,
// so machine-authority handlers refuse it.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if pc, ok := c.(peerCarrier); ok {
		return WithPeer(ctx, pc.peerInfo())
	}
	return ctx
}

// requireAdministrator wraps a handler that changes machine authority (the signer set, the
// genesis policy, the daemon itself). Only root on Unix, or an elevated Administrators token on
// Windows, may reach it; the owner's ordinary account gets 403.
func requireAdministrator(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := PeerFrom(r.Context())
		if !ok || !p.Administrator {
			writeProblem(w, http.StatusForbidden, "forbidden_not_administrator",
				"這個操作需要管理員權限：請以 root（sudo）或系統管理員身分重新執行")
			return
		}
		h(w, r)
	}
}
